// Exit store: the Go port of lib/exits.sh (read, never executed).
//
// What lives here:
//   - Exit CRUD on the on-disk layout (add_exit / del_exit /
//     rename_exit / list_exits / set_exit / exit_up / exit_down).
//   - The current-exit transaction (apply_current_exit).
//   - Health checks (check_exits, UP/DOWN output format unchanged).
//   - The sing-box legacy migration (migrate_singbox_exits).
//
// What deliberately does NOT live here (M13, data plane):
//   - Starting/stopping exit instances (wg-quick, sing-box units),
//     nft / policy routing, TUN devices. Those are behind the
//     ExitEngine interface: this package defines it, M13 implements
//     it, and the store calls it at exactly the points exits.sh
//     invoked wg-quick / systemctl / 5gpn-apply-exit.sh.
//   - Probing *through* a running exit instance. The default Prober
//     is the direct endpoint TCP probe (egress.DirectProber); M13
//     may inject an engine-backed Prober via SetProber.
//
// File layout (unchanged paths, changed .yaml content):
//   - /var/lib/5gpn/exits/<name>.type   protocol type, exits.sh vocabulary
//     (shadowsocks/vmess/trojan/vless/hysteria2/tuic/anytls/socks/
//     http/wireguard/router), one line.
//   - /var/lib/5gpn/exits/<name>.yaml  FORMAT CHANGE (see below).
//   - /var/lib/5gpn/exits/<name>.uri   original proxy share URI, 0600.
//   - /etc/wireguard/pgw-<name>.conf  WireGuard exits (no .yaml).
//   - /opt/5gpn/etc/current-exit   current exit name, one line.
//
// The exits dir moved from /etc/5gpn/exits to /var/lib/5gpn/exits
// in fix10 (5gpn-next): ProtectSystem=full mounts /etc read-only,
// so the Bot could not write new exits there (EROFS). Files left
// in the old dir are moved on layout (migrateLegacyExitsLocked).
//
// .yaml FORMAT CHANGE -- mihomo is gone (REWRITE_PLAN §1.4), so the
// .yaml file no longer holds a mihomo TUN config. It now holds the
// node.Parsed JSON for the exit's URI (encoding/json, indented,
// 0600): the full parsed node metadata M13 builds sing-box outbounds
// from. The exit name itself is NOT in that JSON -- node.Parsed.Name
// is the URI fragment/hostname, which may differ from the exit name
// -- the name comes from the filename, exactly as the .type file
// already worked. WireGuard exits keep no .yaml (their source of
// truth is the wg conf). A .yaml written by the old mihomo generator
// ({"proxies": [...]}) is recognised on read as legacy: ListExits
// still extracts its server/port for display and marks Legacy=true,
// but it is not a usable new-format record -- re-add the exit from
// its original share link, as the sing-box migration already told
// users to do.
//
// Configuration fields new to this package (internal/config/config.go
// is NOT modified, per the task constraint): ExitPaths and the
// ExitStore hooks below. Callers that need them (cmd/5gpn-ctl in M12,
// the Bot in M6) use this package directly.
package manage

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/node"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
)

// Default production paths, mirroring the shell variables
// EXITS_DIR / WG_DIR / CONF_DIR.
//
// Exits live in /var/lib, not /etc (fix10, 5gpn-next AddEgress):
// both services run with ProtectSystem=full, which mounts /etc
// read-only, so runtime writes to /etc/5gpn/exits fail with EROFS.
// /var/lib/5gpn is already in both units' ReadWritePaths. Config
// (rules.conf, policy-map.conf) stays in /etc/5gpn: it is config,
// not runtime state.
const (
	DefaultExitsDir = "/var/lib/5gpn/exits"
	// LegacyExitsDir is the pre-fix10 exit location. Files found
	// there are moved to DefaultExitsDir on layout (see
	// migrateLegacyExitsLocked); it is never written to anymore.
	LegacyExitsDir      = "/etc/5gpn/exits"
	DefaultWireGuardDir = "/etc/wireguard"
	DefaultConfDir      = "/opt/5gpn/etc"
)

// ExitPaths locates the on-disk exit state. Empty fields resolve to
// the production defaults (see resolved).
type ExitPaths struct {
	// ExitsDir holds <name>.yaml / .type / .uri (default
	// /var/lib/5gpn/exits).
	ExitsDir string
	// LegacyExitsDir is the pre-fix10 exit location
	// (/etc/5gpn/exits). When set and different from ExitsDir,
	// files found there are moved into ExitsDir on layout (see
	// migrateLegacyExitsLocked). Empty means "no legacy dir to
	// migrate from" (tests, fresh installs).
	LegacyExitsDir string
	// WireGuardDir holds pgw-<name>.conf (default /etc/wireguard).
	WireGuardDir string
	// ConfDir holds current-exit (default /opt/5gpn/etc).
	ConfDir string
	// RulesFile is /etc/5gpn/rules.conf: used to refuse deleting an
	// exit routing rules still reference, and to rewrite references
	// on rename. Empty means "no rules file known".
	RulesFile string
}

func (p ExitPaths) resolved() ExitPaths {
	if p.ExitsDir == "" {
		p.ExitsDir = DefaultExitsDir
	}
	if p.WireGuardDir == "" {
		p.WireGuardDir = DefaultWireGuardDir
	}
	if p.ConfDir == "" {
		p.ConfDir = DefaultConfDir
	}
	return p
}

// CurrentExitFile is <ConfDir>/current-exit.
func (p ExitPaths) CurrentExitFile() string {
	return filepath.Join(p.resolved().ConfDir, "current-exit")
}

// LiveExitFile is <ConfDir>/live-exit: the exit the gateway
// process is actually running on, published by the gateway
// itself (Manager.Reload and Runtime.ApplyCurrentExit). The
// current-exit file is the *requested* default; the live-exit
// file is the *effective* one. They disagree when a SIGHUP
// reload failed inside the gateway and rolled back (1.2.10:
// the bridge config was gone, the reload failed, the gateway
// kept FINAL=DIRECT while current-exit already said WTT) --
// the Bot reads this file after a switch to verify the reload
// really landed, instead of trusting that SIGHUP was delivered.
func (p ExitPaths) LiveExitFile() string {
	return filepath.Join(p.resolved().ConfDir, "live-exit")
}

// TypeFile is <ExitsDir>/<name>.type.
func (p ExitPaths) TypeFile(name string) string {
	return filepath.Join(p.resolved().ExitsDir, name+".type")
}

// YAMLFile is <ExitsDir>/<name>.yaml.
func (p ExitPaths) YAMLFile(name string) string {
	return filepath.Join(p.resolved().ExitsDir, name+".yaml")
}

// URIFile is <ExitsDir>/<name>.uri.
func (p ExitPaths) URIFile(name string) string {
	return filepath.Join(p.resolved().ExitsDir, name+".uri")
}

// WireGuardFile is <WireGuardDir>/pgw-<name>.conf.
func (p ExitPaths) WireGuardFile(name string) string {
	return filepath.Join(p.resolved().WireGuardDir, "pgw-"+name+".conf")
}

// ExitRemover is the optional data-plane hook for deleting an
// exit's bridge. An ExitEngine that implements it has its bridge
// stopped AND its bridge config deleted on DeleteExit; an engine
// that does not (older fakes) keeps the previous best-effort Down
// behaviour. SingBoxEngine implements it.
type ExitRemover interface {
	Remove(ctx context.Context, exit *egress.Exit) error
}

// ExitEngine is the data-plane callback interface for exit
// lifecycle. This package defines it; M13 implements it.
//
//   - Up brings one exit's data-plane instance up (exits.sh exit_up:
//     wg-quick up for WireGuard, starting the per-exit sing-box unit
//     for proxy exits).
//   - Down brings it down (exit_down: wg-quick down + removing the
//     runtime interface-alias symlink, or stopping the unit).
//   - Apply is called after current-exit has been written, at the
//     point exits.sh ran /usr/local/bin/5gpn-apply-exit.sh: re-apply
//     the fwmark rule / default route for the newly selected exit and
//     reload the engine. Returning an error aborts the switch and the
//     store rolls current-exit back.
//
// A nil engine means "data plane not wired yet": ApplyCurrentExit
// still performs the file transaction (write + rollback on Apply
// failure is vacuous), while the explicit ExitUp / ExitDown
// operations refuse with egress.ErrEngineNotWired, since there is
// nothing to bring up or down.
type ExitEngine interface {
	Up(ctx context.Context, exit *egress.Exit) error
	Down(ctx context.Context, exit *egress.Exit) error
	Apply(ctx context.Context, name string) error
}

// ExitInfo is one row of list_exits: the exit's identity, endpoint,
// display detail and whether it is the current exit.
type ExitInfo struct {
	Name string
	// Type is the .type vocabulary (shadowsocks/vmess/.../wireguard/
	// router/direct for the synthetic "local" row).
	Type string
	// Server / Port are the node endpoint ("" / 0 when unknown).
	Server string
	Port   int
	// Addr is "host:port" when the endpoint is known, else "".
	Addr string
	// Detail is the list_exits detail column: "host:port" for proxy
	// exits, the WireGuard Endpoint for wireguard, "rules:N" for the
	// router, "from this server" for local.
	Detail string
	// URI is the original proxy share URI, when recorded.
	URI string
	// Current is true when this exit is named in current-exit.
	Current bool
	// Legacy is true when a .yaml file exists but is not new-format
	// node.Parsed JSON (i.e. an old mihomo config). Server/Port are
	// filled best-effort from its proxies[0] entry.
	Legacy bool
}

// CheckResult is one row of check_exits. String renders the original
// output line exactly: "  <name>  <host:port>  <state>\n" (the
// host:port field is empty when the endpoint is unknown, leaving the
// double space the original printf produced).
type CheckResult struct {
	Name string
	// Endpoint is "host:port" or "" when unknown.
	Endpoint string
	// State is an egress.ProbeState value (UP/DOWN/TIMEOUT/
	// DNS_ERROR/UNKNOWN/UDP_UNTESTED).
	State egress.ProbeState
}

// String renders one check_exits output line.
func (r CheckResult) String() string {
	return fmt.Sprintf("  %s  %s  %s\n", r.Name, r.Endpoint, r.State)
}

// FormatCheckResults renders a whole check_exits output.
func FormatCheckResults(results []CheckResult) string {
	var b strings.Builder
	for _, r := range results {
		b.WriteString(r.String())
	}
	return b.String()
}

// LegacyMigration is the result of MigrateSingBoxLegacy.
type LegacyMigration struct {
	// Moved lists the exit names whose *.json was backed up.
	Moved []string
	// BackupDir is <ExitsDir>/singbox-backup.
	BackupDir string
	// CurrentReset is true when the current exit was one of the
	// moved legacy exits, so current-exit was reset to "local".
	CurrentReset bool
	// Warnings carries the original warn texts (backup location,
	// re-add advice) plus notes about steps this package does not
	// perform (stopping sing-box units, flushing the exit routing
	// table/rule -- M13/M9 host work).
	Warnings []string
}

// ExitStore owns the on-disk exit state at ExitPaths. It is safe for
// concurrent use.
type ExitStore struct {
	mu         sync.Mutex
	paths      ExitPaths
	engine     ExitEngine
	prober     egress.Prober
	legacyStop func(ctx context.Context) error
	// egressVerifier, when set, end-to-end verifies a named exit
	// before it becomes the current exit (P3: SwitchEgress runs
	// verifyEgress(addr, 8s) through the exit's SOCKS5 bridge).
	// A failed verification rejects the switch; the previous
	// current-exit is untouched. The runtime wires it to the
	// sing-box engine's SocksAddr + egress.VerifyEgress.
	egressVerifier func(ctx context.Context, name string) error
	// addVerifier, when set, end-to-end verifies a newly stored
	// exit before the add returns (fix10, 5gpn-next AddEgress:
	// verify-then-keep-or-rollback). It receives the stored
	// *egress.Exit (loaded from the just-written files). A failure
	// rolls the exit files back, so a broken exit never lands in
	// the list — and the Manager never syncs it into config
	// either, since it only syncs on store success. Nil means no
	// add-time verification (tests, and processes that never add).
	// Production wires it to a temporary sing-box bridge
	// (manage.NewAddBridgeVerifier): the bridge is started, the
	// 12s registration gate proves real data flow through the
	// node, then the bridge is torn down again.
	addVerifier func(ctx context.Context, exit *egress.Exit) error
	// routingLock, when set, acquires the routing flock
	// (rules.Store.Lock) around reads and writes of the rules
	// file (M16): the rules Store serialises its own SetRules /
	// AddRule through that flock, and the exit store's rule
	// guards and rewrites must serialise against it too, or a
	// concurrent Bot edit can interleave with a delete/rename
	// and lose a rule line. Unset, the default routing lock
	// (rules.NewStore().Lock, honouring PGW_ROUTING_LOCK_FILE)
	// is used. Manager.SetRulesStore wires the attached store's
	// Lock here so both sides flock the same file.
	routingLock func() (func(), error)
}

// NewExitStore returns a store for paths (empty fields resolve to
// the production defaults).
func NewExitStore(paths ExitPaths) *ExitStore {
	return &ExitStore{paths: paths.resolved()}
}

// Paths returns the store's resolved paths.
func (s *ExitStore) Paths() ExitPaths { return s.paths }

// SetEngine installs the data-plane engine (M13). Nil clears it.
func (s *ExitStore) SetEngine(e ExitEngine) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.engine = e
}

// SetProber installs the health prober. Nil restores the default
// DirectProber (direct endpoint TCP probe). M13 installs an
// engine-backed prober here to probe *through* an exit instance.
func (s *ExitStore) SetProber(p egress.Prober) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prober = p
}

// SetLegacyStopper installs the callback that stops legacy sing-box
// units during MigrateSingBoxLegacy (exits.sh: systemctl stop
// '5gpn-singbox@*.service'). Nil means the units are left alone;
// the migration still moves the files and resets current-exit.
func (s *ExitStore) SetLegacyStopper(fn func(ctx context.Context) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.legacyStop = fn
}

// SetEgressVerifier installs the switch-time end-to-end check for
// a named exit (P3). Nil means no verification: the switch relies
// on the engine's own registration gate (process.Manager.Add
// validates a fresh bridge before registering it). With a verifier
// installed, a failed check rejects the switch before
// current-exit is written, and the newly brought-up bridge is
// brought back down best-effort.
func (s *ExitStore) SetEgressVerifier(fn func(ctx context.Context, name string) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.egressVerifier = fn
}

// SetAddVerifier installs the add-time end-to-end check for a
// newly stored exit (fix10, 5gpn-next AddEgress). Nil means no
// verification: the add only parses and stores. With a verifier
// installed, a failed check rolls the exit files back and the add
// fails, so a broken exit never lands in the list. The verifier
// receives the stored *egress.Exit; it must never echo the exit's
// URI or credentials in its error (the Bot shows the error to the
// user verbatim).
func (s *ExitStore) SetAddVerifier(fn func(ctx context.Context, exit *egress.Exit) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addVerifier = fn
}

// SetRoutingLock installs the routing flock used around rules-file
// reads and writes (M16). Pass a rules.Store's Lock method value;
// nil restores the default routing lock. Callers must not hold
// the lock while calling in: every helper below acquires and
// releases it for one read/write, so nested acquisition would
// block on its own flock.
func (s *ExitStore) SetRoutingLock(fn func() (func(), error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routingLock = fn
}

// lockRouting acquires the routing flock for one rules-file
// read/write. Callers hold s.mu already; the flock is a separate
// (cross-process) lock and is released by the returned unlock
// function. A failure to acquire it fails the operation rather
// than racing the rules store.
func (s *ExitStore) lockRouting() (func(), error) {
	if s.routingLock != nil {
		return s.routingLock()
	}
	return rules.NewStore().Lock()
}

func (s *ExitStore) proberOrDefault() egress.Prober {
	if s.prober == nil {
		return egress.NewDirectProber()
	}
	return s.prober
}

// EnsureLayout creates the exit directories (setup_exit_switching:
// WG_DIR and EXITS_DIR 0700, CONF_DIR as-is), migrates any legacy
// exit files into the new dir, and writes a default current-exit
// of "local" when none exists.
func (s *ExitStore) EnsureLayout() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureLayoutLocked(); err != nil {
		return err
	}
	if _, err := os.Stat(s.paths.CurrentExitFile()); err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		if err := writeFileAtomic(s.paths.CurrentExitFile(), []byte("local\n"), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// LoadExit returns the metadata record for one exit (the parsed
// node for URI exits, the WireGuard config for WireGuard exits).
// It is the loader the sing-box engine's Apply step uses to resolve
// an exit name to the record its bridge is built from.
func (s *ExitStore) LoadExit(name string) (*egress.Exit, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadExitLocked(name)
}

// CurrentExit reads current-exit (missing or blank means "local",
// as in exits.sh).
func (s *ExitStore) CurrentExit() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentExitLocked()
}

func (s *ExitStore) currentExitLocked() (string, error) {
	data, err := os.ReadFile(s.paths.CurrentExitFile())
	if err != nil {
		if os.IsNotExist(err) {
			return egress.Local, nil
		}
		return "", err
	}
	name := strings.TrimSpace(string(data))
	if name == "" {
		return egress.Local, nil
	}
	// Legacy value: "smart" was the removed three-way mode. The
	// single engine always runs now, so a stored "smart" means
	// the default exit is local (direct); the file itself is
	// rewritten to "local" by the config migration in
	// manage.Open, this read just never surfaces the dead mode.
	if name == egress.Smart {
		return egress.Local, nil
	}
	return name, nil
}

// LiveExit reads the gateway-published live-exit file: the exit
// the gateway process is actually running on. Unlike
// CurrentExit, a missing file is NOT "local" -- it means the
// gateway has never published (a pre-1.2.11 gateway, or a
// gateway that never started), so the caller gets ("", err)
// and must treat the live exit as unknown rather than assume
// local. A blank file also reads as "" (unknown).
func (s *ExitStore) LiveExit() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := os.ReadFile(s.paths.LiveExitFile())
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// PublishLiveExit records name as the exit this process is
// actually running on, for other processes (the Bot) to verify
// a switch against. Only the gateway process calls it
// (Manager.Reload, Runtime.ApplyCurrentExit): the Bot and ctl
// own no data plane, so their Manager must never publish.
func (s *ExitStore) PublishLiveExit(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeFileAtomic(s.paths.LiveExitFile(), []byte(name+"\n"), 0o644)
}

// Exists mirrors exits.sh exit_exists: a .type file or a WireGuard
// config with the name.
func (s *ExitStore) Exists(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.existsLocked(name)
}

func (s *ExitStore) existsLocked(name string) bool {
	if _, err := os.Stat(s.paths.TypeFile(name)); err == nil {
		return true
	}
	if _, err := os.Stat(s.paths.WireGuardFile(name)); err == nil {
		return true
	}
	return false
}

// TypeOf mirrors exits.sh exit_type: the .type file wins; otherwise
// a WireGuard config means "wireguard"; otherwise "".
func (s *ExitStore) TypeOf(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.typeOfLocked(name)
}

func (s *ExitStore) typeOfLocked(name string) string {
	if data, err := os.ReadFile(s.paths.TypeFile(name)); err == nil {
		return strings.TrimSpace(string(data))
	}
	if _, err := os.Stat(s.paths.WireGuardFile(name)); err == nil {
		return egress.TypeWireGuard
	}
	return ""
}

// Names mirrors exits.sh list_exit_names: .type basenames plus
// pgw-*.conf names (symlinks skipped -- they are runtime interface
// aliases for Unicode names), deduplicated and sorted. The
// synthetic "local" (本机直出) is always first: it has no on-disk
// file, but it is a first-class switchable exit (5gpn-next lists
// DIRECT the same way), so the Bot's exit list and any other
// switch target must include it. It is prepended here, not in
// namesLocked, because ListExits and CheckExits use namesLocked
// for on-disk exits only (ListExits prepends its own local row;
// CheckExits probes only on-disk exits).
func (s *ExitStore) Names() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names, err := s.namesLocked()
	if err != nil {
		return nil, err
	}
	return append([]string{egress.Local}, names...), nil
}

func (s *ExitStore) namesLocked() ([]string, error) {
	seen := map[string]bool{}
	add := func(name string) {
		if name != "" {
			seen[name] = true
		}
	}
	if entries, err := os.ReadDir(s.paths.ExitsDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".type") {
				continue
			}
			add(strings.TrimSuffix(e.Name(), ".type"))
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if entries, err := os.ReadDir(s.paths.WireGuardDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasPrefix(e.Name(), "pgw-") || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			info, err := e.Info()
			if err != nil || info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			add(strings.TrimSuffix(strings.TrimPrefix(e.Name(), "pgw-"), ".conf"))
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

// ListExits mirrors exits.sh list_exits: the synthetic "local" row
// first, then every exit sorted by name. Detail is the endpoint for
// proxy/WireGuard exits, "rules:N" for the router, and "from this
// server" for local. Link up/down is NOT reported here: it needs
// `ip link` state, which is host-level (M9/M13); the --list-exits
// CLI (M12) adds it from the engine.
func (s *ExitStore) ListExits() ([]ExitInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, _ := s.currentExitLocked()
	out := []ExitInfo{{
		Name:    egress.Local,
		Type:    egress.TypeDirect,
		Detail:  "from this server",
		Current: current == egress.Local,
	}}
	names, err := s.namesLocked()
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		info := s.infoLocked(name)
		info.Current = name == current
		out = append(out, info)
	}
	return out, nil
}

// infoLocked builds one ExitInfo without taking the lock.
func (s *ExitStore) infoLocked(name string) ExitInfo {
	info := ExitInfo{Name: name, Type: s.typeOfLocked(name)}
	switch info.Type {
	case egress.TypeWireGuard:
		if wg, err := migrate.ParseWireGuardFile(s.paths.WireGuardFile(name), name); err == nil {
			info.Server, info.Port = wg.Server, wg.Port
			info.Addr = wg.Endpoint
			info.Detail = wg.Endpoint
		}
	case egress.TypeRouter:
		info.Detail = fmt.Sprintf("rules:%d", s.ruleCountLocked())
	default:
		if p, ok := s.readParsedLocked(name); ok {
			info.Server, info.Port = p.Server, p.Port
			info.Addr = p.Addr
			info.Detail = p.Addr
			info.URI = p.URI
		} else if data, err := os.ReadFile(s.paths.URIFile(name)); err == nil {
			if p, err := node.Parse(strings.TrimSpace(string(data))); err == nil {
				info.Server, info.Port = p.Server, p.Port
				info.Addr = p.Addr
				info.Detail = p.Addr
				info.URI = p.URI
			}
		} else if data, err := os.ReadFile(s.paths.YAMLFile(name)); err == nil {
			// Legacy mihomo .yaml: extract proxies[0] best-effort.
			if server, port := legacyYAMLServer(data); server != "" {
				info.Server, info.Port = server, port
				info.Addr = net.JoinHostPort(server, strconv.Itoa(port))
				info.Detail = info.Addr
				info.Legacy = true
			}
		}
		if info.Detail == "" {
			info.Detail = "?"
		}
	}
	return info
}

// readParsedLocked reads <name>.yaml as new-format node.Parsed JSON.
func (s *ExitStore) readParsedLocked(name string) (*node.Parsed, bool) {
	data, err := os.ReadFile(s.paths.YAMLFile(name))
	if err != nil {
		return nil, false
	}
	var p node.Parsed
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, false
	}
	// A legacy mihomo config also parses as JSON in general but has
	// no server at the top level; treat that as "not new format".
	if p.Server == "" {
		return nil, false
	}
	return &p, true
}

// loadExitLocked builds the egress.Exit metadata record for engine
// calls (ExitUp/Down, Apply). Best-effort: a record is returned even
// when endpoint details cannot be read.
func (s *ExitStore) loadExitLocked(name string) (*egress.Exit, error) {
	typ := s.typeOfLocked(name)
	if typ == "" {
		return nil, fmt.Errorf("%w: %q", egress.ErrExitNotFound, name)
	}
	if typ == egress.TypeWireGuard {
		if wg, err := migrate.ParseWireGuardFile(s.paths.WireGuardFile(name), name); err == nil {
			return egress.ExitFromWireGuard(wg), nil
		}
		return &egress.Exit{Name: name, Type: typ}, nil
	}
	if p, ok := s.readParsedLocked(name); ok {
		return egress.ExitFromParsed(name, p), nil
	}
	if data, err := os.ReadFile(s.paths.URIFile(name)); err == nil {
		if p, err := node.Parse(strings.TrimSpace(string(data))); err == nil {
			return egress.ExitFromParsed(name, p), nil
		}
	}
	return &egress.Exit{Name: name, Type: typ}, nil
}

// ruleCountLocked counts non-blank, non-comment lines in the rules
// file (exits.sh list_exits: grep -cvE '^[[:space:]]*(#|;|$)').
func (s *ExitStore) ruleCountLocked() int {
	if s.paths.RulesFile == "" {
		return 0
	}
	data, err := os.ReadFile(s.paths.RulesFile)
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		n++
	}
	return n
}

// ---------------------------------------------------------------------------
// add_exit
// ---------------------------------------------------------------------------

var uriLineRe = regexp.MustCompile(`(?i)^\s*(ss|vmess|trojan|vless|hysteria2|hy2|tuic|anytls|socks5h|socks5|socks|http|https)://`)

// AddExit adds an exit named name from src, mirroring add_exit's
// input handling: src may be a path to a file holding the config, a
// proxy URI, or WireGuard config text. A URI is detected by the
// scheme of its first URI-looking line (as in exits.sh); otherwise
// the input must be a WireGuard config ([Interface] + [Peer]).
// AddExitReader is the stdin equivalent.
func (s *ExitStore) AddExit(name, src string) (ExitInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	content, err := s.readAddSource(src)
	if err != nil {
		return ExitInfo{}, err
	}
	return s.addContentLocked(name, content)
}

// AddExitReader adds an exit from a stream (the "paste a config,
// end with Ctrl-D" path of add_exit).
func (s *ExitStore) AddExitReader(name string, r io.Reader) (ExitInfo, error) {
	content, err := io.ReadAll(r)
	if err != nil {
		return ExitInfo{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addContentLocked(name, content)
}

// AddExitURI adds a proxy-URI exit explicitly (no auto-detection).
// Layout (including the legacy migration) runs before the exists
// check, so an exit migrated in from the old dir is visible to it.
func (s *ExitStore) AddExitURI(name, uri string) (ExitInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureLayoutLocked(); err != nil {
		return ExitInfo{}, err
	}
	if err := egress.ValidateExitName(name); err != nil {
		return ExitInfo{}, err
	}
	if s.existsLocked(name) {
		return ExitInfo{}, fmt.Errorf("%w: %q", egress.ErrExitExists, name)
	}
	return s.addURILocked(name, strings.TrimSpace(uri), "", "", "")
}

// AddExitWireGuard adds a WireGuard exit explicitly from wg conf text.
// Layout (including the legacy migration) runs before the exists
// check, so an exit migrated in from the old dir is visible to it.
func (s *ExitStore) AddExitWireGuard(name, wgConf string) (ExitInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureLayoutLocked(); err != nil {
		return ExitInfo{}, err
	}
	if err := egress.ValidateExitName(name); err != nil {
		return ExitInfo{}, err
	}
	if s.existsLocked(name) {
		return ExitInfo{}, fmt.Errorf("%w: %q", egress.ErrExitExists, name)
	}
	return s.addWireGuardLocked(name, wgConf)
}

// readAddSource resolves add_exit's $2: an existing file is read,
// anything else is taken literally (URI or WireGuard text).
func (s *ExitStore) readAddSource(src string) ([]byte, error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return nil, fmt.Errorf("usage: add-exit <name> [wg.conf | proxy URI]")
	}
	if info, err := os.Stat(src); err == nil && info.Mode().IsRegular() {
		return os.ReadFile(src)
	}
	return []byte(src), nil
}

func (s *ExitStore) addContentLocked(name string, content []byte) (ExitInfo, error) {
	// Layout (including the legacy migration) runs before the
	// exists check, so an exit migrated in from the old dir is
	// visible to it.
	if err := s.ensureLayoutLocked(); err != nil {
		return ExitInfo{}, err
	}
	if err := egress.ValidateExitName(name); err != nil {
		return ExitInfo{}, err
	}
	if s.existsLocked(name) {
		return ExitInfo{}, fmt.Errorf("%w: %q", egress.ErrExitExists, name)
	}
	text := strings.ReplaceAll(string(content), "\r\n", "\n")
	uri := firstURILine(text)
	if uri != "" {
		user, pass, remoteDNS := extractProxyCreds(text)
		return s.addURILocked(name, uri, user, pass, remoteDNS)
	}
	if !hasSection(text, "Interface") || !hasSection(text, "Peer") {
		return ExitInfo{}, fmt.Errorf("not a URI and not a WireGuard config (no proxy URI or [Interface])")
	}
	return s.addWireGuardLocked(name, text)
}

// addURILocked parses the URI with node.Parse and writes the new
// format files: <name>.yaml (node.Parsed JSON), <name>.uri (raw URI,
// 0600) and <name>.type. user/pass/remoteDNS are the inline
// credential lines add_exit greps out of pasted input; like the
// PGW_USER / PGW_PASS / PGW_REMOTE_DNS overrides in
// mihomo-exit-config.py (and node.Parse), they only apply to
// socks5/http proxies.
func (s *ExitStore) addURILocked(name, uri, user, pass, remoteDNS string) (ExitInfo, error) {
	parsed, err := node.Parse(uri)
	if err != nil {
		return ExitInfo{}, fmt.Errorf("failed to parse URI: %w", err)
	}
	if typ := egress.TypeForParsed(parsed); typ == egress.TypeSOCKS || typ == "http" {
		if user != "" {
			parsed.Username = user
		}
		if pass != "" {
			parsed.Password = pass
		}
	}
	if truthy(remoteDNS) {
		parsed.RemoteDNS = true
	}
	yamlData, err := json.MarshalIndent(parsed, "", "  ")
	if err != nil {
		return ExitInfo{}, err
	}
	yamlData = append(yamlData, '\n')
	if err := writeFileAtomic(s.paths.YAMLFile(name), yamlData, 0o600); err != nil {
		return ExitInfo{}, err
	}
	if err := writeFileAtomic(s.paths.URIFile(name), []byte(uri+"\n"), 0o600); err != nil {
		_ = os.Remove(s.paths.YAMLFile(name))
		return ExitInfo{}, err
	}
	if err := writeFileAtomic(s.paths.TypeFile(name), []byte(egress.TypeForParsed(parsed)+"\n"), 0o644); err != nil {
		_ = os.Remove(s.paths.YAMLFile(name))
		_ = os.Remove(s.paths.URIFile(name))
		return ExitInfo{}, err
	}
	// Add-time verification (fix10, 5gpn-next): prove the node
	// end-to-end before the add returns; a failure rolls the
	// files back, so a broken exit never lands in the list.
	if err := s.verifyAddedLocked(name); err != nil {
		return ExitInfo{}, err
	}
	return s.infoLocked(name), nil
}

// addWireGuardLocked validates and stores a WireGuard config.
// Validation is deliberately stricter than exits.sh (which only
// required [Interface] and [Peer] sections): the config must also
// parse via the shared migrate parser -- a Peer Endpoint and an IPv4
// Interface Address are required, exactly as wg_to_proxy needs them
// to build a usable exit. The stored config forces "Table = off"
// (exits.sh sed), so the tunnel never installs routes of its own:
// routing stays with the project's nft/policy routing.
// The add-time `wg-quick installed` check from exits.sh is NOT done
// here: bringing the tunnel up is the engine's job (ExitUp, M13).
// Add-time verification (fix10) still proves the tunnel end-to-end
// through a temporary sing-box bridge (userspace wireguard
// outbound, no wg-quick), via the store's addVerifier hook.
func (s *ExitStore) addWireGuardLocked(name, wgConf string) (ExitInfo, error) {
	if !hasSection(wgConf, "Interface") {
		return ExitInfo{}, fmt.Errorf("invalid WireGuard config (missing [Interface])")
	}
	if !hasSection(wgConf, "Peer") {
		return ExitInfo{}, fmt.Errorf("invalid WireGuard config (missing [Peer])")
	}
	normalised := normalizeWireGuardTable(wgConf)
	if _, err := migrate.ParseWireGuardText(normalised, s.paths.WireGuardFile(name), name); err != nil {
		return ExitInfo{}, fmt.Errorf("invalid WireGuard config: %w", err)
	}
	if err := writeFileAtomic(s.paths.WireGuardFile(name), []byte(normalised), 0o600); err != nil {
		return ExitInfo{}, err
	}
	if err := writeFileAtomic(s.paths.TypeFile(name), []byte(egress.TypeWireGuard+"\n"), 0o644); err != nil {
		_ = os.Remove(s.paths.WireGuardFile(name))
		return ExitInfo{}, err
	}
	// Add-time verification (fix10, 5gpn-next): prove the tunnel
	// end-to-end before the add returns; a failure rolls the
	// files back, so a broken exit never lands in the list.
	// WireGuard is verified through its sing-box bridge the same
	// way as proxy exits (userspace wireguard outbound, no
	// wg-quick), via the same verifier hook.
	if err := s.verifyAddedLocked(name); err != nil {
		return ExitInfo{}, err
	}
	return s.infoLocked(name), nil
}

// firstURILine returns the first line that starts with a supported
// proxy URI scheme, trimmed (exits.sh greps the same scheme list and
// takes the first match).
func firstURILine(text string) string {
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(strings.TrimRight(line, "\r"))
		if uriLineRe.MatchString(trimmed) {
			return trimmed
		}
	}
	return ""
}

// extractProxyCreds greps the inline credential lines add_exit reads
// out of pasted input: user:/username:, pass:/password:,
// remote-dns:. First match wins per key.
func extractProxyCreds(text string) (user, pass, remoteDNS string) {
	userRe := regexp.MustCompile(`(?im)^\s*(?:user|username)\s*[:=]\s*(.+?)\s*$`)
	passRe := regexp.MustCompile(`(?im)^\s*(?:pass|password)\s*[:=]\s*(.+?)\s*$`)
	dnsRe := regexp.MustCompile(`(?im)^\s*remote-?dns\s*[:=]\s*(.+?)\s*$`)
	if m := userRe.FindStringSubmatch(text); m != nil {
		user = m[1]
	}
	if m := passRe.FindStringSubmatch(text); m != nil {
		pass = m[1]
	}
	if m := dnsRe.FindStringSubmatch(text); m != nil {
		remoteDNS = m[1]
	}
	return user, pass, remoteDNS
}

// hasSection reports whether text has a "[Name]" section header
// (case-insensitive, leading whitespace tolerated).
func hasSection(text, section string) bool {
	re := regexp.MustCompile(`(?im)^\s*\[` + regexp.QuoteMeta(section) + `\]\s*$`)
	return re.MatchString(text)
}

// normalizeWireGuardTable forces "Table = off" in a WireGuard
// config, mirroring the exits.sh sed: every "Table = ..." line
// becomes "Table = off"; when there is none, "Table = off" is
// inserted right after the [Interface] line.
func normalizeWireGuardTable(conf string) string {
	lines := strings.Split(conf, "\n")
	tableRe := regexp.MustCompile(`(?i)^\s*table\s*=`)
	found := false
	for i, line := range lines {
		if tableRe.MatchString(line) {
			lines[i] = "Table = off"
			found = true
		}
	}
	if !found {
		for i, line := range lines {
			if strings.EqualFold(strings.TrimSpace(line), "[Interface]") {
				lines = append(lines[:i+1], append([]string{"Table = off"}, lines[i+1:]...)...)
				break
			}
		}
	}
	return strings.Join(lines, "\n")
}

func truthy(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func (s *ExitStore) ensureLayoutLocked() error {
	if err := os.MkdirAll(s.paths.ExitsDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(s.paths.WireGuardDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(s.paths.ConfDir, 0o755); err != nil {
		return err
	}
	return s.migrateLegacyExitsLocked()
}

// migrateLegacyExitsLocked moves exit files left in the pre-fix10
// location (LegacyExitsDir, /etc/5gpn/exits) into the live ExitsDir.
// It runs on every layout (add + EnsureLayout), so an upgrade that
// lands the new code migrates the tree on the next add or install
// step, before any exists check can see a half-moved state.
//
//   - A file whose name already exists in the new dir is left in
//     place: the new file wins, the legacy one stays invisible and
//     harmless (the operator can delete the legacy dir).
//   - Directories (e.g. a stale singbox-backup) are left alone.
//   - The legacy dir itself is removed best-effort once empty.
//   - A real failure (unreadable dir, failed move) fails the
//     layout loudly instead of silently stranding exits: the
//     operator moves them by hand. Both dirs are on the root
//     filesystem, so os.Rename never crosses devices here.
func (s *ExitStore) migrateLegacyExitsLocked() error {
	legacy := s.paths.LegacyExitsDir
	if legacy == "" || legacy == s.paths.ExitsDir {
		return nil
	}
	entries, err := os.ReadDir(legacy)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		src := filepath.Join(legacy, e.Name())
		dst := filepath.Join(s.paths.ExitsDir, e.Name())
		if _, err := os.Stat(dst); err == nil {
			continue
		}
		if err := os.Rename(src, dst); err != nil {
			return fmt.Errorf("migrate legacy exit %s: %w", e.Name(), err)
		}
	}
	_ = os.Remove(legacy)
	return nil
}

// verifyAddedLocked runs the add-time verifier (when installed) for
// a just-stored exit and rolls the exit files back on failure, so a
// broken exit never lands in the list (5gpn-next AddEgress:
// "verify-then-keep-or-rollback"). It runs under the store lock:
// the exit must not be visible to a concurrent list/switch before
// it is proven good, and the add already blocks its caller for the
// bounded check. The verification context is Background: the add
// methods are synchronous file operations with no caller
// cancellation, and the check itself is bounded by the 12s
// registration gate inside the bridge manager.
func (s *ExitStore) verifyAddedLocked(name string) error {
	if s.addVerifier == nil {
		return nil
	}
	exit, err := s.loadExitLocked(name)
	if err != nil {
		s.removeExitFilesLocked(name)
		return fmt.Errorf("load just-added exit %q: %w", name, err)
	}
	if err := s.addVerifier(context.Background(), exit); err != nil {
		s.removeExitFilesLocked(name)
		return err
	}
	return nil
}

// removeExitFilesLocked deletes an exit's stored files (the
// .yaml/.type/.uri set plus the WireGuard conf). It is the add-time
// rollback: unlike DeleteExit it takes no engine or rule-reference
// role, because the exit was never live.
func (s *ExitStore) removeExitFilesLocked(name string) {
	_ = os.Remove(s.paths.YAMLFile(name))
	_ = os.Remove(s.paths.TypeFile(name))
	_ = os.Remove(s.paths.URIFile(name))
	_ = os.Remove(s.paths.WireGuardFile(name))
	ifaceConf := filepath.Join(s.paths.WireGuardDir, egress.InterfaceName(name)+".conf")
	if ifaceConf != s.paths.WireGuardFile(name) {
		_ = os.Remove(ifaceConf)
	}
}

// ---------------------------------------------------------------------------
// del_exit
// ---------------------------------------------------------------------------

// DeleteExit removes an exit, mirroring del_exit: "local" cannot be
// removed, unknown exits are an error, exits referenced by routing
// rules or a policy mapping are refused, and the active exit is
// switched to "local" first. Unlike the original, the switch to
// local is NOT best-effort (M14): if it fails, the exit is left in
// place and the error is returned — deleting the files while the
// exit is still the current exit would leave current-exit naming
// an exit that no longer exists. The bridge
// removal is not best-effort either — an engine that implements ExitRemover stops
// the bridge and deletes its config, and a failure there fails
// the deletion, so a deleted exit never leaves a bridge running.
func (s *ExitStore) DeleteExit(ctx context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if name == "" {
		return fmt.Errorf("usage: del-exit <name>")
	}
	if name == egress.Local {
		return fmt.Errorf("'local' cannot be removed")
	}
	if !s.existsLocked(name) {
		return fmt.Errorf("%w: %q", egress.ErrExitNotFound, name)
	}
	if ref, err := s.referencedByRulesLocked(name); err != nil {
		return err
	} else if ref {
		return fmt.Errorf("cannot remove exit %q: it is referenced by routing rules", name)
	}
	if current, _ := s.currentExitLocked(); current == name {
		// M14: the switch to local must succeed before any file
		// is deleted. The original ignored this failure, which
		// deleted the active exit out from under current-exit.
		if _, _, err := s.applyCurrentExitLocked(ctx, egress.Local); err != nil {
			return fmt.Errorf("cannot remove active exit %q: switch to local failed: %w", name, err)
		}
	}
	if s.engine != nil {
		if exit, err := s.loadExitLocked(name); err == nil {
			// N2: deleting an exit must reclaim its bridge —
			// stop the process and delete the bridge config
			// (/opt/5gpn/etc/sing-box/<name>.json). Down alone
			// only stops the instance and keeps the config, and
			// a bridge started by another process would not
			// even be stopped. When the engine cannot reclaim
			// the bridge the deletion fails loudly instead of
			// claiming success while a bridge keeps running.
			// Engines without Remove keep the old best-effort
			// Down.
			if remover, ok := s.engine.(ExitRemover); ok {
				if err := remover.Remove(ctx, exit); err != nil {
					return err
				}
			} else {
				_ = s.engine.Down(ctx, exit)
			}
		}
	}
	_ = os.Remove(s.paths.WireGuardFile(name))
	// Runtime interface-alias symlink (exit_down removes it when it
	// differs from the stored conf).
	ifaceConf := filepath.Join(s.paths.WireGuardDir, egress.InterfaceName(name)+".conf")
	if ifaceConf != s.paths.WireGuardFile(name) {
		_ = os.Remove(ifaceConf)
	}
	_ = os.Remove(s.paths.YAMLFile(name))
	_ = os.Remove(s.paths.TypeFile(name))
	_ = os.Remove(s.paths.URIFile(name))
	// Legacy mihomo runtime dir, if a previous install left one.
	_ = os.RemoveAll(filepath.Join(s.paths.ConfDir, "mihomo", name))
	return nil
}

// ---------------------------------------------------------------------------
// rename_exit
// ---------------------------------------------------------------------------

// RenameExit renames an exit, mirroring rename_exit including its
// transactional shape: a snapshot is taken first, the active exit is
// switched to local, files are moved, routing-rule references are
// rewritten (bare names and proxy:<name> alike, to proxy:<new>),
// the single policy engine rebuilds from the rules on the next
// reload, and the exit is re-activated when it was active. Any
// failure after the first mutation rolls the files (and
// current-exit) back from the snapshot; engine state during rollback
// is best-effort, file state is exact.
//
// Differences from the original, all forced by the rewrite:
//   - The .yaml content is NOT rewritten: the new-format .yaml is
//     node.Parsed JSON, which carries no exit-name field (the name
//     comes from the filename), so a rename is a plain file move.
//     (The original rewrote the mihomo tun device name.)
//   - There is no router config to regenerate: the single policy
//     engine rebuilds from the rules on the next reload, so the
//     references are rewritten and the rename succeeds.
func (s *ExitStore) RenameExit(ctx context.Context, oldName, newName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if oldName == "" || newName == "" {
		return fmt.Errorf("usage: rename-exit <old> <new>")
	}
	if oldName == egress.Local || oldName == egress.Smart {
		return fmt.Errorf("%q cannot be renamed", oldName)
	}
	if newName == egress.Local || newName == egress.Smart {
		return fmt.Errorf("%q is a reserved exit name", newName)
	}
	if err := egress.ValidateExitName(newName); err != nil {
		return err
	}
	if !s.existsLocked(oldName) {
		return fmt.Errorf("%w: %q", egress.ErrExitNotFound, oldName)
	}
	if s.existsLocked(newName) {
		return fmt.Errorf("%w: %q", egress.ErrExitExists, newName)
	}
	current, _ := s.currentExitLocked()
	oldActive := current == oldName
	rulesRef, err := s.referencedByRulesLocked(oldName)
	if err != nil {
		return err
	}
	// Snapshot everything the rename can touch. current-exit is
	// kept separately: it must NOT be restored before the
	// re-activation attempt, or that attempt would see
	// name==current and no-op (the original rollback re-activates
	// from "local" for the same reason).
	snap := newRenameSnapshot(s.paths, oldName, newName, []string{s.paths.RulesFile})
	if err := snap.take(); err != nil {
		return err
	}
	rollback := func() {
		snap.restoreFiles()
		if oldActive {
			if _, _, err := s.applyCurrentExitLocked(ctx, oldName); err != nil {
				// Engine re-activation failed: at least leave
				// the current-exit file as it was.
				_ = writeFileAtomic(s.paths.CurrentExitFile(), snap.current, 0o644)
			}
		} else {
			_ = writeFileAtomic(s.paths.CurrentExitFile(), snap.current, 0o644)
		}
	}
	fail := func(err error) error {
		rollback()
		return err
	}

	if oldActive {
		if _, _, err := s.applyCurrentExitLocked(ctx, egress.Local); err != nil {
			return fmt.Errorf("failed to switch active exit %q to local before rename: %w", oldName, err)
		}
	}
	moves := [][2]string{
		{s.paths.TypeFile(oldName), s.paths.TypeFile(newName)},
		{s.paths.WireGuardFile(oldName), s.paths.WireGuardFile(newName)},
		{s.paths.YAMLFile(oldName), s.paths.YAMLFile(newName)},
		{s.paths.URIFile(oldName), s.paths.URIFile(newName)},
	}
	for _, mv := range moves {
		if _, err := os.Stat(mv[0]); err != nil {
			continue
		}
		if err := os.Rename(mv[0], mv[1]); err != nil {
			return fail(fmt.Errorf("failed to rename exit %q: %w", oldName, err))
		}
	}
	// Legacy mihomo runtime dir, if present.
	oldRuntime := filepath.Join(s.paths.ConfDir, "mihomo", oldName)
	newRuntime := filepath.Join(s.paths.ConfDir, "mihomo", newName)
	if _, err := os.Stat(oldRuntime); err == nil {
		if err := os.Rename(oldRuntime, newRuntime); err != nil {
			return fail(fmt.Errorf("failed to rename exit %q: %w", oldName, err))
		}
	}
	if rulesRef {
		if err := s.rewriteRulesTargetLocked(oldName, newName); err != nil {
			return fail(fmt.Errorf("failed to rewrite rules for renamed exit %q: %w", oldName, err))
		}
	}
	if oldActive {
		if _, _, err := s.applyCurrentExitLocked(ctx, newName); err != nil {
			return fail(fmt.Errorf("renamed exit but failed to activate %q; previous exit restored: %w", newName, err))
		}
	}
	// A managed node has its own unit even when it is not the current exit.
	if mover, ok := s.engine.(interface {
		RenameNode(context.Context, string, *egress.Exit) error
	}); ok {
		exit, err := s.loadExitLocked(newName)
		if err != nil {
			return fail(err)
		}
		if err := mover.RenameNode(ctx, oldName, exit); err != nil {
			return fail(err)
		}
	}

	return nil
}

// renameSnapshot is the in-memory equivalent of rename_exit's
// mktemp backup dir: file bytes + modes for everything a rename can
// touch, plus the pre-rename current-exit content (kept separate so
// rollback can re-activate before restoring the file).
type renameSnapshot struct {
	paths   ExitPaths
	oldName string
	newName string
	files   []string
	bytes   map[string][]byte
	modes   map[string]os.FileMode
	exists  map[string]bool
	current []byte
}

func newRenameSnapshot(paths ExitPaths, oldName, newName string, extra []string) *renameSnapshot {
	files := []string{
		paths.TypeFile(oldName),
		paths.WireGuardFile(oldName),
		paths.YAMLFile(oldName),
		paths.URIFile(oldName),
	}
	files = append(files, extra...)
	return &renameSnapshot{
		paths:   paths,
		oldName: oldName,
		newName: newName,
		files:   files,
		bytes:   map[string][]byte{},
		modes:   map[string]os.FileMode{},
		exists:  map[string]bool{},
		current: []byte("local\n"),
	}
}

func (snap *renameSnapshot) take() error {
	if data, err := os.ReadFile(snap.paths.CurrentExitFile()); err == nil {
		snap.current = data
	}
	for _, path := range snap.files {
		if path == "" {
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			if os.IsNotExist(err) {
				snap.exists[path] = false
				continue
			}
			return err
		}
		snap.exists[path] = true
		snap.modes[path] = info.Mode().Perm()
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		snap.bytes[path] = data
	}
	return nil
}

// restoreFiles removes any new-name files a partial rename created,
// then writes the old files back with their original modes.
func (snap *renameSnapshot) restoreFiles() {
	for _, newPath := range []string{
		snap.paths.TypeFile(snap.newName),
		snap.paths.WireGuardFile(snap.newName),
		snap.paths.YAMLFile(snap.newName),
		snap.paths.URIFile(snap.newName),
	} {
		_ = os.Remove(newPath)
	}
	for _, path := range snap.files {
		if path == "" {
			continue
		}
		if !snap.exists[path] {
			_ = os.Remove(path)
			continue
		}
		_ = writeFileAtomic(path, snap.bytes[path], snap.modes[path])
	}
	// The legacy runtime dir is moved, not copied: move it back
	// (it was not removed above -- only the new-name *files* were).
	oldRuntime := filepath.Join(snap.paths.ConfDir, "mihomo", snap.oldName)
	newRuntime := filepath.Join(snap.paths.ConfDir, "mihomo", snap.newName)
	if _, err := os.Stat(newRuntime); err == nil {
		_ = os.RemoveAll(oldRuntime)
		_ = os.Rename(newRuntime, oldRuntime)
	}
}

// ---------------------------------------------------------------------------
// set_exit / apply_current_exit
// ---------------------------------------------------------------------------

// ApplyCurrentExit sets the default exit, mirroring set_exit +
// apply_current_exit as one atomic transaction. There is no mode
// anymore: the single policy engine always runs, and the
// current-exit file records only which exit is the default (the
// FINAL fallback for unmatched foreign traffic).
//
//  1. Same-as-current is a no-op (changed=false).
//  2. "local": write current-exit, notify the engine, best-effort
//     bring the previous exit down.
//  3. Any other name must exist; the engine brings it up first
//     (exit_up, failing the switch when it fails), then current-exit
//     is written, then the engine is notified (Apply). If Apply
//     fails, current-exit is rolled back to the previous value and
//     the new exit is brought down best-effort.
//  4. The previous exit is brought down best-effort afterwards.
//  5. A preflight probe runs last (warnings only, never failing the
//     switch -- preflight_exit always returns 0 in the original).
//  6. "smart" is rejected: it was the removed mode, not an exit.
//
// What is NOT done here (M13/host work, behind Engine.Apply):
// the fwmark ip rule, the table-100 default route, and starting the
// exit instance -- exits.sh did those in set_exit /
// 5gpn-apply-exit.sh with `ip` / wg-quick / systemctl. With no
// engine installed the switch is file-only, which is the documented
// degraded mode until M13 wires the engine in.
func (s *ExitStore) ApplyCurrentExit(ctx context.Context, name string) (changed bool, warnings []string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applyCurrentExitLocked(ctx, name)
}

// SetExit is ApplyCurrentExit discarding the preflight warnings
// (use ApplyCurrentExit when the warnings matter, e.g. the CLI).
func (s *ExitStore) SetExit(ctx context.Context, name string) error {
	_, _, err := s.ApplyCurrentExit(ctx, name)
	return err
}

func (s *ExitStore) applyCurrentExitLocked(ctx context.Context, name string) (bool, []string, error) {
	if name == "" {
		return false, nil, fmt.Errorf("usage: set-exit <name|local>")
	}
	prev, _ := s.currentExitLocked()
	if name == prev {
		return false, nil, nil
	}
	switch name {
	case egress.Local:
		if err := s.writeCurrentExitLocked(name); err != nil {
			return false, nil, err
		}
		if s.engine != nil {
			if err := s.engine.Apply(ctx, name); err != nil {
				_ = s.writeCurrentExitLocked(prev)
				return false, nil, err
			}
			if prev != egress.Local {
				if exit, err := s.loadExitLocked(prev); err == nil {
					_ = s.engine.Down(ctx, exit)
				}
			}
		}
		return true, nil, nil
	default:
		if !s.existsLocked(name) {
			return false, nil, fmt.Errorf("unknown exit %q. Add it first: --add-exit %s <conf|uri>", name, name)
		}
		exit, err := s.loadExitLocked(name)
		if err != nil {
			return false, nil, err
		}
		if s.engine != nil {
			if err := s.engine.Up(ctx, exit); err != nil {
				return false, nil, fmt.Errorf("failed to bring up exit %q: %w", name, err)
			}
			// Switch-time verification (P3): the bridge is up
			// but unproven — a real GET /generate_204 through
			// its SOCKS5 address proves the full chain before
			// it becomes the current exit. On failure the
			// bridge is brought back down best-effort and the
			// switch is refused; the previous current-exit is
			// untouched (it has not been written yet, and Apply
			// has not run). Registration-time validation
			// (process.Manager.Add) already gates fresh
			// bridges; this covers bridges that were healthy
			// when registered and broke since.
			if s.egressVerifier != nil {
				if err := s.egressVerifier(ctx, name); err != nil {
					downCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					_ = s.engine.Down(downCtx, exit)
					cancel()
					return false, nil, fmt.Errorf("exit %q failed verification: %w", name, err)
				}
			}
		}
		if err := s.writeCurrentExitLocked(name); err != nil {
			return false, nil, err
		}
		if s.engine != nil {
			if err := s.engine.Apply(ctx, name); err != nil {
				_ = s.writeCurrentExitLocked(prev)
				_ = s.engine.Down(ctx, exit)
				return false, nil, err
			}
			if prev != egress.Local {
				if prevExit, err := s.loadExitLocked(prev); err == nil {
					_ = s.engine.Down(ctx, prevExit)
				}
			}
		}
		return true, s.preflightLocked(ctx, name), nil
	}
}

func (s *ExitStore) writeCurrentExitLocked(name string) error {
	return writeFileAtomic(s.paths.CurrentExitFile(), []byte(name+"\n"), 0o644)
}

// ---------------------------------------------------------------------------
// exit_up / exit_down
// ---------------------------------------------------------------------------

// ExitUp brings one exit up via the engine (exits.sh exit_up). With
// no engine installed it fails with egress.ErrEngineNotWired: there
// is no wg-quick / sing-box to invoke yet (M13).
func (s *ExitStore) ExitUp(ctx context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return egress.ErrEngineNotWired
	}
	exit, err := s.loadExitLocked(name)
	if err != nil {
		return err
	}
	return s.engine.Up(ctx, exit)
}

// ExitDown brings one exit down via the engine (exits.sh exit_down).
// With no engine installed it fails with ErrEngineNotWired.
func (s *ExitStore) ExitDown(ctx context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return egress.ErrEngineNotWired
	}
	exit, err := s.loadExitLocked(name)
	if err != nil {
		return err
	}
	return s.engine.Down(ctx, exit)
}

// ---------------------------------------------------------------------------
// check_exits
// ---------------------------------------------------------------------------

// CheckExits mirrors exits.sh check_exits: one CheckResult per exit,
// sorted by name, router exits skipped, states from
// egress.ProbeStateFor (UDP-only types UDP_UNTESTED, missing
// endpoint UNKNOWN, otherwise the injected Prober -- default the
// direct endpoint TCP probe). Render with FormatCheckResults for the
// original "  <name>  <host:port>  <state>" lines.
func (s *ExitStore) CheckExits(ctx context.Context) ([]CheckResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names, err := s.namesLocked()
	if err != nil {
		return nil, err
	}
	prober := s.proberOrDefault()
	out := []CheckResult{}
	for _, name := range names {
		typ := s.typeOfLocked(name)
		if typ == egress.TypeRouter {
			continue
		}
		out = append(out, s.checkOneLocked(ctx, name, typ, prober))
	}
	return out, nil
}

// CheckExit probes a single exit (router exits have nothing to
// probe and are an error, as check_exits skips them).
func (s *ExitStore) CheckExit(ctx context.Context, name string) (CheckResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.existsLocked(name) {
		return CheckResult{}, fmt.Errorf("%w: %q", egress.ErrExitNotFound, name)
	}
	typ := s.typeOfLocked(name)
	if typ == egress.TypeRouter {
		return CheckResult{}, fmt.Errorf("exit %q is a router; nothing to probe", name)
	}
	return s.checkOneLocked(ctx, name, typ, s.proberOrDefault()), nil
}

func (s *ExitStore) checkOneLocked(ctx context.Context, name, typ string, prober egress.Prober) CheckResult {
	host, port := "", 0
	if exit, err := s.loadExitLocked(name); err == nil {
		host, port = exit.Server, exit.Port
	}
	endpoint := ""
	if host != "" && port >= 1 && port <= 65535 {
		endpoint = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return CheckResult{
		Name:     name,
		Endpoint: endpoint,
		State:    egress.ProbeStateFor(ctx, typ, host, port, prober),
	}
}

// preflightLocked mirrors exits.sh preflight_exit: an endpoint check
// only, never an authenticated tunnel test. A legacy router-typed
// exit recurses into the exits the routing rules name (skipping
// direct/block/self and router-typed targets); anything else is
// probed once and DNS_ERROR / DOWN / TIMEOUT produce the original
// warn texts. The returned warnings never fail a switch.
func (s *ExitStore) preflightLocked(ctx context.Context, name string) []string {
	typ := s.typeOfLocked(name)
	if typ == egress.TypeRouter {
		var warnings []string
		seen := map[string]bool{name: true}
		for _, target := range s.ruleTargetsLocked() {
			switch target {
			case "", "direct", "block", name:
				continue
			}
			if seen[target] {
				continue
			}
			seen[target] = true
			if s.typeOfLocked(target) == egress.TypeRouter {
				continue
			}
			warnings = append(warnings, s.preflightLocked(ctx, target)...)
		}
		return warnings
	}
	host, port := "", 0
	if exit, err := s.loadExitLocked(name); err == nil {
		host, port = exit.Server, exit.Port
	}
	state := egress.ProbeStateFor(ctx, typ, host, port, s.proberOrDefault())
	switch state {
	case egress.ProbeDNSError:
		return []string{fmt.Sprintf("Exit '%s': server DNS resolution failed; check host DNS before judging the node.", name)}
	case egress.ProbeDOWN, egress.ProbeTimeout:
		return []string{fmt.Sprintf("Exit '%s': endpoint TCP probe failed (%s); this does not verify the proxy tunnel.", name, state)}
	default:
		return nil
	}
}

// ---------------------------------------------------------------------------
// migrate_singbox_exits
// ---------------------------------------------------------------------------

// MigrateSingBoxLegacy ports exits.sh migrate_singbox_exits: every
// *.json in the exits dir is a legacy sing-box exit; it is moved to
// <ExitsDir>/singbox-backup/ together with its .type file, and when
// the current exit was one of them, current-exit is reset to "local".
// With no legacy files it is a no-op (and creates no backup dir).
// The legacyStop callback (systemctl stop '5gpn-singbox@*.service')
// runs when installed; errors are recorded as warnings, not fatal,
// as in the original (|| true). NOT done here: flushing the exit
// routing table / deleting the fwmark rule when the current exit is
// reset (ip route / ip rule -- M9 host work).
func (s *ExitStore) MigrateSingBoxLegacy(ctx context.Context) (LegacyMigration, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	backup := filepath.Join(s.paths.ExitsDir, "singbox-backup")
	current, _ := s.currentExitLocked()
	entries, err := os.ReadDir(s.paths.ExitsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return LegacyMigration{}, nil
		}
		return LegacyMigration{}, err
	}
	var moved []string
	currentRemoved := false
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".json")
		if name == current {
			currentRemoved = true
		}
		if err := os.MkdirAll(backup, 0o700); err != nil {
			return LegacyMigration{}, err
		}
		if err := os.Rename(filepath.Join(s.paths.ExitsDir, e.Name()), filepath.Join(backup, name+".json")); err != nil {
			return LegacyMigration{}, err
		}
		moved = append(moved, name)
		if _, err := os.Stat(s.paths.TypeFile(name)); err == nil {
			if err := os.Rename(s.paths.TypeFile(name), filepath.Join(backup, name+".type")); err != nil {
				return LegacyMigration{}, err
			}
		}
	}
	if len(moved) == 0 {
		return LegacyMigration{}, nil
	}
	sort.Strings(moved)
	migration := LegacyMigration{Moved: moved, BackupDir: backup, CurrentReset: currentRemoved}
	if s.legacyStop != nil {
		if err := s.legacyStop(ctx); err != nil {
			migration.Warnings = append(migration.Warnings, fmt.Sprintf("stopping legacy sing-box units failed (ignored): %v", err))
		}
	}
	if currentRemoved {
		if err := s.writeCurrentExitLocked(egress.Local); err != nil {
			return migration, err
		}
	}
	migration.Warnings = append(migration.Warnings,
		fmt.Sprintf("Legacy sing-box exits were backed up to %s.", backup),
		"Re-add URI exits from their original share links; smart rules can then be rebuilt with --set-rules.",
		"Note: stopping sing-box units and flushing the exit routing table/rule are host/data-plane steps, not done by this migration.",
	)
	return migration, nil
}

// ---------------------------------------------------------------------------
// rules.conf / policy-map.conf references (del/rename guards)
// ---------------------------------------------------------------------------

// referencedByRulesLocked mirrors del_exit's awk: a routing rule
// whose last comma field (trimmed) names the exit -- either the
// bare name or the canonical proxy:<name> action -- skipping blank
// and comment (#/;) lines. A FINAL line naming the exit counts
// too: the exit is still referenced until the default moves.
func (s *ExitStore) referencedByRulesLocked(name string) (bool, error) {
	if s.paths.RulesFile == "" {
		return false, nil
	}
	// M16: read under the routing flock, so a concurrent
	// SetRules/AddRule cannot rewrite the file mid-read.
	unlock, err := s.lockRouting()
	if err != nil {
		return false, err
	}
	defer unlock()
	data, err := os.ReadFile(s.paths.RulesFile)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		parts := strings.Split(trimmed, ",")
		if ruleActionNamesExit(strings.TrimSpace(parts[len(parts)-1]), name) {
			return true, nil
		}
	}
	return false, nil
}

// ruleActionNamesExit reports whether a rule action (the last comma
// field) names an exit: the bare name, or the canonical proxy:<name>.
func ruleActionNamesExit(action, name string) bool {
	if action == name {
		return true
	}
	return strings.EqualFold(action, "proxy:"+name)
}

// dropRulesTargetLocked deletes the rule lines whose action names an
// exit (bare name or proxy:<name>, including a FINAL line naming
// it), preserving every other line byte-for-byte. It is the
// no-store fallback for Manager.DeleteExit; with a rules store
// attached the drop goes through the store (SetRules) so the
// compiled table refreshes atomically. The read-modify-write runs
// under the routing flock (M16).
func (s *ExitStore) dropRulesTargetLocked(name string) error {
	path := s.paths.RulesFile
	if path == "" {
		return nil
	}
	unlock, err := s.lockRouting()
	if err != nil {
		return err
	}
	defer unlock()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var kept []string
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			kept = append(kept, line)
			continue
		}
		parts := strings.Split(trimmed, ",")
		if ruleActionNamesExit(strings.TrimSpace(parts[len(parts)-1]), name) {
			continue
		}
		kept = append(kept, line)
	}
	return writeFileAtomic(path, []byte(strings.Join(kept, "\n")), 0o644)
}

// ruleTargetsLocked returns the unique, sorted exits the routing
// rules name (bare names and proxy:<name> actions alike,
// direct/block excluded). It is the router-exit preflight source:
// with the policy map gone, the rules are the only place that
// still names which exits traffic goes to.
func (s *ExitStore) ruleTargetsLocked() []string {
	if s.paths.RulesFile == "" {
		return nil
	}
	// Same routing-flock discipline as the other rules-file
	// readers (M16): a concurrent rewrite must not interleave
	// with this read. A lock failure yields no targets (the
	// caller treats it as "nothing to pre-start").
	unlock, err := s.lockRouting()
	if err != nil {
		return nil
	}
	defer unlock()
	data, err := os.ReadFile(s.paths.RulesFile)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		parts := strings.Split(trimmed, ",")
		action := strings.TrimSpace(parts[len(parts)-1])
		name := action
		if strings.HasPrefix(strings.ToLower(action), "proxy:") {
			name = strings.TrimSpace(action[len("proxy:"):])
		}
		switch strings.ToLower(name) {
		case "", "direct", "local", "block", "reject":
			continue
		}
		seen[name] = true
	}
	out := make([]string, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// rewriteRulesTargetLocked rewrites the last comma field old->proxy:new
// in rules.conf, preserving every other line byte-for-byte (the
// rename_exit awk, minus the trailing-newline handling). Both
// spellings of the reference are rewritten: the bare exit name
// and the canonical proxy:<name> action. The read-modify-write
// runs under the routing flock (M16).
func (s *ExitStore) rewriteRulesTargetLocked(oldName, newName string) error {
	path := s.paths.RulesFile
	unlock, err := s.lockRouting()
	if err != nil {
		return err
	}
	defer unlock()
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		parts := strings.Split(line, ",")
		if ruleActionNamesExit(strings.TrimSpace(parts[len(parts)-1]), oldName) {
			parts[len(parts)-1] = "proxy:" + newName
			lines[i] = strings.Join(parts, ",")
		}
	}
	return writeFileAtomic(path, []byte(strings.Join(lines, "\n")), 0o644)
}

// legacyYAMLServer extracts proxies[0].server/port from an old
// mihomo .yaml (JSON) for display purposes.
func legacyYAMLServer(data []byte) (string, int) {
	var cfg struct {
		Proxies []struct {
			Server string `json:"server"`
			Port   int    `json:"port"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil || len(cfg.Proxies) == 0 {
		return "", 0
	}
	return cfg.Proxies[0].Server, cfg.Proxies[0].Port
}

// writeFileAtomic writes data to path via a temp file in the same
// directory + rename (the config.Save pattern), with perm.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".exit-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
