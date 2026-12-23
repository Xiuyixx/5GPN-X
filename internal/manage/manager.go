// Package manage composes configuration, migration, policy, and egress state.
package manage

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/apps"
	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/dns"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/policy"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

type Paths struct {
	Config string
	// ExitsDir is the LIVE exit tree (/var/lib/5gpn/exits in
	// production). Empty means DefaultExitsDir. It is separate
	// from Legacy.ExitsDir: that is the PRE-move location the
	// store migrates files out of (and LoadLegacy reads), not
	// the live dir.
	ExitsDir string
	Legacy   migrate.Paths
}

type Manager struct {
	mu    sync.RWMutex
	paths Paths
	cfg   config.Config
	exits *ExitStore
	// table is the latest compiled rule table (D21): the single
	// source of truth for live decisions, swapped atomically on
	// every successful Regen (see SetRulesStore). Nil means "no
	// compiled table yet" and Decision falls back to parsing
	// cfg.Rules, as before.
	table atomic.Pointer[rules.Table]
	// rulesStore is the rules.Store the table is compiled from
	// (nil until SetRulesStore). Stored atomically because Apply
	// refreshes the table while the exit store may hold Manager.mu.
	rulesStore atomic.Pointer[rules.Store]
	// engine is the single compiled policy engine (P1): the same
	// chain DoT, the TCP gateway and QUIC decide through. It is
	// rebuilt whenever the table, policy map, config or builtin
	// sets change, and swapped atomically so in-flight decisions
	// keep using the old engine (hot reload drops no connection).
	engine atomic.Pointer[policy.Engine]
	// builtinSets are the named rule sets for BuiltinPost
	// ("cn-domain", "geoip:cn"), supplied by the ruleset loader
	// (P2). Nil until supplied; the engine's safety valve is armed
	// only once they are supplied (see policy.Compile).
	builtinSets map[string]*ruleset.Set
	// builtinFiles records the cache file metadata of the builtin sets
	// last loaded into builtinSets, so a SIGHUP reload can tell a
	// real content change (the Fetcher only rewrites the cache
	// file when the bytes changed) from a no-op reload without
	// re-parsing 110k domains every time.
	builtinFiles map[string]os.FileInfo
	// registry is the live egress dialer registry, wired by
	// install.Runtime (P5): the gateway holds the same instance,
	// so a probe or a hot reload sees the same dialers the data
	// plane uses. Nil until wired; Registry() falls back to a
	// DIRECT-only registry.
	registry atomic.Pointer[egress.Registry]
	// migrationNotes records what the one-time text-config
	// migration (P7) did on Open: gateway_ip rewrite, diff
	// verification skips, backups. Empty on a normal open of an
	// existing JSON config. Read via MigrationNotes.
	migrationNotes []string
	// updater is the self-update backend (P7 implements it); nil
	// means updates are not enabled in this process.
	updater Updater
	// runtimeReloader rebuilds the live egress dialers after a
	// config reload (installed by install.Runtime); nil means the
	// engine rebuild is the whole reload.
	runtimeReloader func(preferIPv4 bool) error
	// bridgeAddr resolves a named exit to its running SOCKS5
	// bridge address (installed by install.Runtime / 5gpn-ctl);
	// nil means "no bridge known in this process", and
	// switch/test verification that needs a bridge is skipped
	// (the engine-wired path verifies again inside
	// ApplyCurrentExit).
	bridgeAddr func(name string) (string, bool)
	// switchVerifier verifies a named exit end-to-end through a
	// temporary bridge (installed by the Bot process, which has
	// no running bridge to resolve via bridgeAddr). It is the
	// Bot-process fallback for switch Gate 2 and TestEgress:
	// without it a Bot switch to a dead exit is silently
	// accepted (fix11 -- that is how HKBN-WTT became default
	// while link=down). Nil means "no fallback verifier in this
	// process" (gateway / ctl, which verify through bridgeAddr
	// or the engine instead).
	switchVerifier func(ctx context.Context, exit *egress.Exit) error
	// fetchRuleSet downloads one rule-set list into the cache
	// (5gpn-next SetAppEgress pre-fetch). Nil means "no
	// pre-fetch": SetApp still applies the Core domains, and
	// the background refresh fills the lists in. Nil by
	// default so unit tests never touch the network from
	// SetApp; production entry points wire the ruleset
	// Fetcher (cmd/5gpn-go, cmd/5gpn-ctl).
	fetchRuleSet func(ctx context.Context, name, url string) (string, error)
	// probeRemote is the DIRECT TestEgress target (default
	// monitor.DefaultProbeRemote); a test seam.
	probeRemote string
	// builtinSources overrides the builtin rule-set sources
	// (SetBuiltinSetSources); nil means "derive from the config
	// rulesets, else the Loyalsoldier defaults".
	builtinSources []ruleset.BuiltinSet
	// defaultExit caches the default exit ("local" or a named
	// exit) from the current-exit file. "" means unknown (no
	// current-exit file seen yet). It is refreshed whenever this
	// manager switches, deletes, or renames the default exit.
	defaultExit string
}

func Open(paths Paths) (*Manager, error) {
	cfg, err := config.Load(paths.Config)
	var notes []string
	if err != nil {
		if !isNotExist(err) {
			return nil, err
		}
		// P7 one-time migration: legacy text files -> JSON.
		// Order matters: back up first, verify the migrated
		// decisions second, write the JSON last. Any failure
		// refuses startup and leaves both the JSON unwritten
		// and the text files untouched.
		cfg, _, err = migrate.LoadLegacy(paths.Legacy)
		if err != nil {
			return nil, fmt.Errorf("migrate legacy state: %w", err)
		}
		if migrated, changed := config.MigrateGatewayIP(cfg); changed {
			cfg = migrated
			notes = append(notes, "gateway_ip <public IP> -> 172.22.0.1 (one-time migration)")
		}
		if err := backupTextConfig(paths.Legacy); err != nil {
			return nil, fmt.Errorf("back up text config before migration: %w", err)
		}
		if note, err := verifyTextMigration(cfg, paths.Legacy); err != nil {
			return nil, fmt.Errorf("text config migration refused: %w", err)
		} else if note != "" {
			notes = append(notes, note)
		}
		if err := cfg.Save(paths.Config); err != nil {
			return nil, err
		}
		notes = append(notes, "migrated legacy text config to "+paths.Config+" (rules.conf/policy-map.conf backed up to .bak)")
	} else if migrated, changed := config.MigrateGatewayIP(cfg); changed {
		// P7: a deployed JSON that still names a legacy public
		// gateway IP is migrated once, in place (atomic save).
		// Any public GatewayIP value is rewritten, not one
		// exact address.
		cfg = migrated
		if err := cfg.Save(paths.Config); err != nil {
			return nil, fmt.Errorf("migrate gateway_ip: %w", err)
		}
		notes = append(notes, "gateway_ip <public IP> -> 172.22.0.1 (one-time migration)")
	}
	// Default-exit migration: a config written before default_exit
	// existed (or one still carrying the removed "smart" mode)
	// derives it from Final and is saved back in place.
	if migrated, changed := config.MigrateDefaultExit(cfg); changed {
		cfg = migrated
		if err := cfg.Save(paths.Config); err != nil {
			return nil, fmt.Errorf("migrate default_exit: %w", err)
		}
		notes = append(notes, "default_exit migrated from final (smart mode removed; default is local)")
	}
	m := &Manager{paths: paths, cfg: cfg, exits: NewExitStore(exitPaths(paths)), migrationNotes: notes}
	// A current-exit file still naming the removed "smart" mode
	// means the default exit is local; rewrite it once so the
	// file never surfaces the dead mode again.
	m.migrateCurrentExitSmart()
	m.refreshDefaultExit()
	return m, nil
}

// migrateCurrentExitSmart rewrites a current-exit file that still
// names the removed "smart" mode to "local" (the default exit the
// smart mode implied). Best-effort: a missing file or a write
// failure is not a startup failure — CurrentExit normalises "smart"
// to "local" on read anyway.
func (m *Manager) migrateCurrentExitSmart() {
	if m.exits == nil {
		return
	}
	path := m.exits.Paths().CurrentExitFile()
	data, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(data)) != egress.Smart {
		return
	}
	if err := os.WriteFile(path, []byte(egress.Local+"\n"), 0o644); err == nil {
		m.migrationNotes = append(m.migrationNotes, "current-exit smart -> local (smart mode removed)")
	}
}

// MigrationNotes reports what the one-time text-config migration
// did when this manager was opened (empty when nothing migrated).
func (m *Manager) MigrationNotes() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]string(nil), m.migrationNotes...)
}

func New(cfg config.Config, path string) *Manager {
	cfg, _ = config.MigrateDefaultExit(cfg)
	return &Manager{paths: Paths{Config: path}, cfg: cfg, exits: NewExitStore(ExitPaths{})}
}

// exitPaths maps the manager's paths onto exit paths. The live
// ExitsDir comes from Paths.ExitsDir (empty means DefaultExitsDir,
// /var/lib/5gpn/exits); Rules comes from migrate.Paths so
// delete/rename reference guards see the same files LoadLegacy
// read. Legacy.ExitsDir is the PRE-move location (/etc/5gpn/exits)
// — the migration source, not the live dir.
func exitPaths(paths Paths) ExitPaths {
	p := ExitPaths{
		ExitsDir:       paths.ExitsDir,
		LegacyExitsDir: paths.Legacy.ExitsDir,
		WireGuardDir:   paths.Legacy.WireGuardDir,
		ConfDir:        paths.Legacy.ConfDir,
		RulesFile:      paths.Legacy.Rules,
	}
	return p.resolved()
}

func (m *Manager) Snapshot() config.Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return clone(m.cfg)
}

func (m *Manager) Decision(appKey, domain string) policy.Decision {
	return m.Engine().Match(appKey, domain)
}

// DecisionIP is Decision for an IP-literal destination.
func (m *Manager) DecisionIP(appKey string, ip netip.Addr) policy.Decision {
	return m.Engine().MatchIP(appKey, ip)
}

// DecisionContext is the takeover path (gateway / QUIC / DoT):
// pure-domain short-circuit, then resolve, then decide with the
// resolved addresses, so IP-CIDR/GEOIP rules apply to domains.
func (m *Manager) DecisionContext(ctx context.Context, appKey, domain string) policy.Decision {
	return m.Engine().MatchContext(ctx, policy.TargetFromHostPortApp(domain, 443, appKey))
}

// Engine returns the current compiled policy engine, building (and
// caching) one from the live config + table when none is cached.
func (m *Manager) Engine() *policy.Engine {
	if e := m.engine.Load(); e != nil {
		return e
	}
	// Publish before releasing the read lock: a concurrent reload must
	// not be overwritten by an older lazy build.
	m.mu.RLock()
	defer m.mu.RUnlock()
	if e := m.engine.Load(); e != nil {
		return e
	}
	e := m.buildEngineLocked()
	m.engine.Store(e)
	return e
}

// SetBuiltinSets supplies the named rule sets BuiltinPost needs
// ("cn-domain", "geoip:cn") and rebuilds the engine. A non-nil map
// (even an empty one) arms the FINAL safety valve in policy.Compile.
// The cache file metadata are recorded best-effort so a later SIGHUP
// reload can tell a real content change from a no-op.
func (m *Manager) SetBuiltinSets(sets map[string]*ruleset.Set) {
	m.mu.Lock()
	m.builtinSets = sets
	m.builtinFiles = builtinCacheFiles(m.cfg.Apps)
	m.mu.Unlock()
	m.engine.Store(nil)
}

// builtinCacheFiles stats the builtin caches (best-effort; a
// missing cache is skipped). The app community lists
// are included, so a refreshed app list triggers a SIGHUP reload
// too.
func builtinCacheFiles(appTargets map[string]string) map[string]os.FileInfo {
	f := ruleset.NewFetcher(ruleset.CacheDir(""))
	out := map[string]os.FileInfo{}
	names := []string{ruleset.BuiltinCNDomainName, ruleset.BuiltinGeoIPCNName}
	for _, bs := range ruleset.AppListSets(appTargets) {
		names = append(names, bs.Name)
	}
	for _, name := range names {
		if info, ok := f.CacheFileInfo(name); ok {
			out[name] = info
		}
	}
	return out
}

// buildEngine compiles the current config + rule table into one
// engine. The default exit reaches the engine as FINAL
// (config.Final, or the rule table's synthesised FINAL); there is
// no mode input anymore.
func (m *Manager) buildEngine() *policy.Engine {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.buildEngineLocked()
}

// buildEngineLocked is buildEngine with Manager.mu already held
// (read or write); it must not take the lock itself.
func (m *Manager) buildEngineLocked() *policy.Engine {
	eng, _ := policy.Compile(policy.CompileOptions{
		Config: m.cfg, Table: m.table.Load(),
		Sets: m.builtinSets,
		// The engine must know every exit the store knows, not
		// just the ones in cfg.Egress: a bare proxy rule resolves
		// to the default egress, and a default switched
		// out-of-band (another process wrote current-exit) to an
		// exit the config file has not re-read yet would
		// otherwise fail closed with "unknown exit" — every
		// rule naming the new default would drop instead of
		// following it. The store is the disk truth; cfg.Egress
		// stays the primary source and this is the fallback.
		ExitExists: func(name string) bool { return m.ExitStore().Exists(name) },
	})
	// D10 (prefer_ipv4, 5gpn-next): the engine's IPv6 fail-fast
	// follows the host's actual IPv6 egress capability, probed
	// once per process (egress.ProbeLocalIPv6) — unless prefer_ipv4
	// is on (the default), in which case IPv6 literals fail fast
	// regardless of what the probe found (D50).
	eng.SetEgressHasV6(!m.cfg.IPv4Preferred() && egress.ProbeLocalIPv6())
	return eng
}

// PreStartRuleExits brings up the bridges for every named exit the
// current engine references (rules + FINAL), closing the f3cd52b gap
// where a named exit was fail-closed at startup because its bridge
// was never started. With no data-plane engine wired (tests, a ctl
// without a data plane) the exits report ErrEngineNotWired and this
// is a no-op.
func (m *Manager) PreStartRuleExits(ctx context.Context) error {
	return m.preStartExits(ctx, m.Engine(), "")
}

// preStartRuleExitsLocked is PreStartRuleExits with Manager.mu
// already held (see Reload).
func (m *Manager) preStartRuleExitsLocked(ctx context.Context) error {
	eng := m.engine.Load()
	if eng == nil {
		eng = m.buildEngineLocked()
		m.engine.Store(eng)
	}
	// The default exit's bridge is already up (bringUpDefaultExitLocked
	// ran first in Reload); pre-starting it again would be a redundant
	// Up.
	return m.preStartExits(ctx, eng, m.currentDefaultExitLocked())
}

func (m *Manager) preStartExits(ctx context.Context, eng *policy.Engine, skip string) error {
	var firstErr error
	for _, name := range eng.ReferencedExits() {
		if name == skip {
			continue
		}
		switch name {
		case "", egress.Local, egress.Direct, "direct":
			continue
		}
		if err := m.ExitUp(ctx, name); err != nil {
			if errors.Is(err, egress.ErrEngineNotWired) {
				continue
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("pre-start exit %q: %w", name, err)
			}
		}
	}
	return firstErr
}

// currentDefaultExit returns the cached default exit, reading the
// current-exit file once when nothing has been cached yet (a missing
// file means "unknown", not "local": managers built without an exit
// tree keep the historical behaviour).
func (m *Manager) currentDefaultExit() string {
	m.mu.RLock()
	if m.defaultExit != "" {
		defer m.mu.RUnlock()
		return m.defaultExit
	}
	m.mu.RUnlock()
	if cur, ok := m.readDefaultExitFile(); ok {
		m.mu.Lock()
		if m.defaultExit == "" {
			m.defaultExit = cur
		}
		d := m.defaultExit
		m.mu.Unlock()
		return d
	}
	return ""
}

// currentDefaultExitLocked is currentDefaultExit with Manager.mu
// already held.
func (m *Manager) currentDefaultExitLocked() string {
	if m.defaultExit != "" {
		return m.defaultExit
	}
	if cur, ok := m.readDefaultExitFile(); ok {
		m.defaultExit = cur
		return cur
	}
	return ""
}

// readDefaultExitFile reads the current-exit file; ok=false when it
// is missing, unreadable, or blank. A legacy "smart" value is
// normalised to "local" (see ExitStore.CurrentExit).
func (m *Manager) readDefaultExitFile() (string, bool) {
	if m.exits == nil {
		return "", false
	}
	data, err := os.ReadFile(m.exits.Paths().CurrentExitFile())
	if err != nil {
		return "", false
	}
	v := strings.TrimSpace(string(data))
	if v == "" {
		return "", false
	}
	if v == egress.Smart {
		return egress.Local, true
	}
	return v, true
}

// refreshDefaultExit re-reads the current-exit file into the
// default-exit cache.
func (m *Manager) refreshDefaultExit() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refreshDefaultExitLocked()
}

// refreshDefaultExitLocked is refreshDefaultExit with Manager.mu
// already held.
func (m *Manager) refreshDefaultExitLocked() {
	if cur, ok := m.readDefaultExitFile(); ok {
		m.defaultExit = cur
	} else {
		m.defaultExit = ""
	}
}

// DefaultExit returns the cached default exit ("local" or a named
// exit; "" when unknown).
func (m *Manager) DefaultExit() string { return m.currentDefaultExit() }

// bridgeAddrResolver, switchVerifierFn, fetchRuleSetFn and
// probeRemoteOrDefault snapshot the process-wired hooks under
// RLock: the setters take the write lock, so an unsynchronised
// read here would race a concurrent Set* call (M22). Callers
// snapshot once and then call the snapshot outside the lock —
// the hooks themselves never touch Manager.mu.
func (m *Manager) bridgeAddrResolver() func(string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.bridgeAddr
}

func (m *Manager) switchVerifierFn() func(context.Context, *egress.Exit) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.switchVerifier
}

func (m *Manager) fetchRuleSetFn() func(context.Context, string, string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.fetchRuleSet
}

func (m *Manager) probeRemoteOrDefault() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.probeRemote == "" {
		return defaultProbeRemote
	}
	return m.probeRemote
}

// SetRulesStore attaches the rules.Store this manager's decision
// table is compiled from, and wires its Apply hook (D21/D16): every
// successful Regen atomically replaces the manager's table, so
// in-process rule changes (Bot, 5gpn-go run) reach the gateway's
// live decider without a restart. In route (ii) there is no separate
// sing-box routing config to render, so the table refresh IS the
// data-plane apply step. The refresh takes no Manager lock (the
// table is swapped atomically), so it is safe to run while the exit
// store holds Manager.mu during a smart switch.
func (m *Manager) SetRulesStore(s *rules.Store) {
	if s == nil {
		return
	}
	m.rulesStore.Store(s)
	// M16: the exit store's rules-file guards/rewrites flock the
	// same lock the rules store serialises through.
	if m.exits != nil {
		m.exits.SetRoutingLock(s.Lock)
	}
	s.Apply = func(md *rules.Model) error {
		m.refreshFromModel(md)
		return nil
	}
}

// SetRuleTable atomically replaces the decision table (the test
// seam for SetRulesStore/RefreshRules).
func (m *Manager) SetRuleTable(table *rules.Table) {
	if table != nil {
		m.table.Store(table)
	}
	m.engine.Store(m.buildEngine())
}

// Reload re-reads the live routing state from disk into this
// manager without restarting the process (N6 hot reload): the
// whole shared config file (5gpn-next Reload semantics --
// another process may have changed any of it), the current-exit
// file (default exit), and, when a rules store is attached, the
// compiled rule table. It is what the running gateway runs on
// SIGHUP (see cmd/5gpn-go runAll): a ctl process in another
// process writes the files, then signals the gateway, and the
// next Decision sees the new rules/exit/app targets with the
// gateway PID unchanged. A compile failure leaves the previous
// table in place (RefreshRules) and is reported, and the bridge
// bring-up below is skipped; the default-exit cache is refreshed
// first, so the exit switch itself still takes effect. A reload
// to a named default exit also brings that exit's bridge up in
// this process (bringUpDefaultExit, N2), so the gateway has a
// dialer for the exit it just switched to.
//
// P5: the whole reload runs under one Manager.mu write lock
// (reloadLocked), so a SIGHUP reload can never interleave with a
// config save and publish an engine built from half-old state
// (the 5gpn-next saveAndReloadLocked / ReloadRuntime model). The
// builtin rule sets are re-read from the cache here too — but only
// when cache metadata changed, so a no-op SIGHUP does not
// re-parse 110k domains or rebuild the engine for identical lists.
func (m *Manager) Reload() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.reloadLocked()
	// Publish the live exit whatever happened: on success it is
	// the newly reloaded default; on a rule-recompile failure
	// (or a failed switch to a new default) reloadLocked
	// restored the previous default, so m.defaultExit is the
	// exit the data plane is actually on either way. When the
	// default did not change, a bridge failure does not restore
	// (reloadLocked keeps the new policy), so the published
	// live exit is the unchanged default. The Bot reads this
	// file after a switch to verify the reload really landed
	// (1.2.11): without it, a reload that failed inside the
	// gateway (1.2.10: missing bridge config) is invisible to
	// the switcher, which only sees SIGHUP delivered.
	// Best-effort -- a publish failure must not fail the reload
	// itself; log it to stderr like watchReloadSignals logs the
	// reload outcome.
	if name := m.defaultExit; name != "" {
		if perr := m.PublishLiveExit(name); perr != nil {
			fmt.Fprintln(os.Stderr, "reload: publish live exit:", perr)
		}
	}
	return err
}

// reloadConfigLocked re-reads the whole shared config file
// (5gpn-next Reload: the file is the single source of truth
// between the gateway, Bot and ctl processes) and invalidates
// the cached engine. Best-effort -- a missing or unreadable
// config keeps the running config. The caller re-applies the
// current-exit sync afterwards (the file's Final/DefaultExit
// may be stale relative to the current-exit file). It runs
// before refreshRulesLocked so the rebuilt engine already
// contains the fresh app rules; when no rules store is attached
// the engine stays invalidated and the next Decision rebuilds
// lazily.
func (m *Manager) reloadConfigLocked() {
	if m.paths.Config == "" {
		return
	}
	cfg, err := config.Load(m.paths.Config)
	if err != nil {
		return
	}
	m.cfg = cfg
	m.engine.Store(nil)
}

// reloadAppTargetsLocked re-reads the app-split targets from the
// shared config file and invalidates the cached engine, so a
// SIGHUP reload picks up a Bot/CLI SetApp the way it already
// picks up a default-exit switch (fix12). Kept as the narrow
// helper for callers that only need the app targets; Reload
// uses the whole-config reloadConfigLocked above.
func (m *Manager) reloadAppTargetsLocked() {
	if m.paths.Config == "" {
		return
	}
	cfg, err := config.Load(m.paths.Config)
	if err != nil {
		return
	}
	if cfg.Apps != nil {
		m.cfg.Apps = cfg.Apps
	}
	m.engine.Store(nil)
}

// reloadLocked is Reload with Manager.mu already held (write).
func (m *Manager) reloadLocked() error {
	// M17: snapshot the pre-reload state up front. reloadConfigLocked
	// replaces m.cfg and invalidates the engine, and the
	// current-exit sync mutates cfg.Final/DefaultExit, before
	// refreshRulesLocked runs — so on a rule-recompile error below
	// the caller would otherwise be left with the new config (and
	// no engine) but the old table. Restore the snapshot when the
	// policy itself fails to compile, or when the default exit
	// changed and its bridge cannot come up (the switch did not
	// land — 1.2.10/1.2.11).
	//
	// When the default did NOT change, a bridge bring-up failure
	// does NOT restore: the policy (engine/table/config) already
	// rebuilt above and stays live. A dead bridge (missing
	// config, crashing sing-box) is a transient health problem
	// the crash supervisor retries, not a reason to discard
	// app-rule or custom-rule changes — the rules are
	// independent of the bridge. Rolling the engine back on a
	// bridge failure (the old behaviour) left the gateway
	// routing AI apps to FINAL/WTT even though the config said
	// DIRECT, because every SIGHUP after the bridge went down
	// silently reverted the policy.
	prevCfg := clone(m.cfg)
	prevDefault := m.defaultExit
	prevEngine := m.engine.Load()
	prevTable := m.table.Load()
	prevSets, prevFiles := m.builtinSets, m.builtinFiles
	restore := func() {
		m.cfg = prevCfg
		m.defaultExit = prevDefault
		m.builtinSets, m.builtinFiles = prevSets, prevFiles
		m.table.Store(prevTable)
		m.engine.Store(prevEngine)
	}
	m.refreshDefaultExitLocked()
	// Keep the config fallback in sync with the default exit the
	// current-exit file names: without an attached rules store the
	// engine falls back to cfg.Final, and a switch made by another
	// process must not leave it pointing at the previous default.
	// (With a store, the compiled table's synthesised FINAL wins
	// over cfg.Final in Compile, so this never overrides a rule.)
	if d := m.currentDefaultExitLocked(); d != "" {
		m.cfg.DefaultExit = d
		m.cfg.Final = config.FinalForDefaultExit(d)
	}
	// Whole config (5gpn-next Reload): another process may have
	// changed anything in the shared config file since startup
	// -- app targets, DNS upstreams, monitor settings, the exit
	// list -- so re-read it all before the rule recompile below
	// rebuilds the engine from it. The current-exit sync above
	// is re-applied after the re-read: the file's Final /
	// DefaultExit may be stale relative to current-exit.
	m.reloadConfigLocked()
	if d := m.currentDefaultExitLocked(); d != "" {
		m.cfg.DefaultExit = d
		m.cfg.Final = config.FinalForDefaultExit(d)
	}
	// A changed default exit invalidates the cached engine, so the
	// pre-start below sees the new FINAL (and an unchanged default
	// keeps the old engine — a failed rule recompile below must
	// not drop the previous table).
	if prevDefault != m.defaultExit {
		m.engine.Store(nil)
	}
	if err := m.refreshRulesLocked(); err != nil {
		restore()
		return err
	}
	m.refreshBuiltinSetsLocked()
	// Both SIGHUP and ReloadRuntime commit through this hook, including
	// soft bridge failures where the new policy remains live.
	commit := func() error {
		if err := m.syncRuntimeLocked(); err != nil {
			restore()
			return fmt.Errorf("reload runtime: registry re-sync failed: %w", err)
		}
		return nil
	}
	if err := m.bringUpDefaultExitLocked(); err != nil {
		if prevDefault != m.defaultExit {
			// The default exit changed and the new bridge
			// cannot come up: the switch did not land. Roll
			// back (the 1.2.10/1.2.11 behaviour) so the live
			// exit stays at the old exit and the Bot can
			// tell the switch failed.
			restore()
			return err
		}
		// The default did not change: the bridge for the SAME
		// exit that was already default cannot come up
		// (flapping / missing config). The policy (app rules,
		// custom rules) already rebuilt above and stays live
		// — a dead bridge must not roll back rule changes
		// (the AI-apps-to-FINAL/WTT bug: every SIGHUP after
		// the bridge went down silently reverted the policy
		// even though the config said DIRECT). Log the bridge
		// failure and report the reload as applied; the
		// bridge is a separate, retryable health problem.
		fmt.Fprintf(os.Stderr, "reload: policy updated but default exit bridge failed: %v\n", err)
		return commit()
	}
	// The single engine always applies, so a reload always
	// pre-starts the bridges for exits the rules reference,
	// closing the f3cd52b gap where a named exit was fail-closed
	// at startup because its bridge was never started.
	if err := m.preStartRuleExitsLocked(context.Background()); err != nil {
		// Same as above: policy stays, bridge failure logged.
		fmt.Fprintf(os.Stderr, "reload: policy updated but rule-exit bridge failed: %v\n", err)
		return commit()
	}
	// A switch away from a named default stops its bridge when
	// no rule/app still references it (fix11): without this, a
	// switch back to local leaves the proxy's sing-box running
	// (the reload only ever brought bridges UP). Best-effort --
	// a stop failure must not fail the reload, and with no
	// engine in this process (ctl / Bot) ExitDown is a no-op.
	if err := commit(); err != nil {
		return err
	}
	m.stopUnusedPrevDefaultLocked(prevDefault)
	return nil
}

// stopUnusedPrevDefaultLocked stops the previous default exit's
// bridge when the default changed away from it and nothing in
// the compiled engine still references it. The engine is the
// one refreshRulesLocked just built, so ReferencedExits reflects
// the new rules; an exit a rule still targets keeps its bridge
// (preStartRuleExitsLocked just brought it up).
func (m *Manager) stopUnusedPrevDefaultLocked(prevDefault string) {
	if prevDefault == "" || prevDefault == m.defaultExit {
		return
	}
	switch prevDefault {
	case egress.Local, egress.Direct, "direct":
		return
	}
	eng := m.engine.Load()
	if eng == nil {
		return
	}
	for _, name := range eng.ReferencedExits() {
		if name == prevDefault {
			return
		}
	}
	_ = m.ExitDown(context.Background(), prevDefault)
}

// Caller holds m.mu. Atomic renames can preserve both size and mtime.
func (m *Manager) builtinFilesChanged(files map[string]os.FileInfo) bool {
	for name, info := range files {
		old := m.builtinFiles[name]
		if old == nil || old.Size() != info.Size() || !old.ModTime().Equal(info.ModTime()) || !os.SameFile(old, info) {
			return true
		}
	}
	return false
}

// refreshBuiltinSetsLocked re-reads the builtin rule sets from the
// cache when cache metadata changed since the sets were last
// loaded. The Fetcher only rewrites a cache file when the bytes
// actually changed, so a file replacement is a real content change; an
// unchanged cache keeps the current sets (and the current engine)
// untouched. A cache that is not Ready (missing / unparseable)
// never replaces good sets. Best-effort and infallible: a SIGHUP
// must not fail because a rule-set cache is unreadable.
func (m *Manager) refreshBuiltinSetsLocked() {
	files := builtinCacheFiles(m.cfg.Apps)
	if len(files) == 0 {
		return
	}
	changed := m.builtinFilesChanged(files)
	if !changed {
		return
	}
	f := ruleset.NewFetcher(ruleset.CacheDir(""))
	load := ruleset.LoadBuiltinSetsCachedFrom(f, ruleset.DefaultBuiltinSetsFor(m.cfg.Apps))
	if !load.Ready() {
		return
	}
	m.builtinSets = load.Sets
	m.builtinFiles = files
	m.engine.Store(nil)
}

// refreshBuiltinSetsIfChanged re-reads the builtin rule sets from
// the cache when cache metadata changed since they were last
// loaded. Fix14: the Bot process has no SIGHUP reload and no
// periodic refresher, so without this the app screens would show
// the startup snapshot forever — a list the gateway's refresher
// (or a SetApp pre-fetch) downloads later would never appear.
// The app screens are the place the staleness is caught: the next
// render after a list changes picks the new counts up. Cache-only
// (no network) and best-effort, like refreshBuiltinSetsLocked:
// an unchanged or not-Ready cache leaves the current sets and
// engine untouched. Called only from Apps, which never holds
// Manager.mu, so the lock dance here cannot deadlock.
func (m *Manager) refreshBuiltinSetsIfChanged() {
	m.mu.RLock()
	files := builtinCacheFiles(m.cfg.Apps)
	changed := m.builtinFilesChanged(files)
	m.mu.RUnlock()
	if !changed {
		return
	}
	m.mu.Lock()
	m.refreshBuiltinSetsLocked()
	m.mu.Unlock()
}

// bringUpDefaultExitLocked is bringUpDefaultExit with Manager.mu
// already held (see Reload).
func (m *Manager) bringUpDefaultExitLocked() error {
	name := m.currentDefaultExitLocked()
	switch name {
	case "", egress.Local, egress.Direct, "direct":
		return nil
	}
	if err := m.ExitUp(context.Background(), name); err != nil {
		if errors.Is(err, egress.ErrEngineNotWired) {
			return nil
		}
		return fmt.Errorf("bring up reloaded exit %q: %w", name, err)
	}
	return nil
}

// bringUpDefaultExit brings the default exit's bridge up in this
// process when the reloaded default exit is a named exit (N2): a
// reload that only refreshed the default exit would leave the
// gateway deciding that exit with no dialer for it, and the
// fail-closed gateway would drop every connection. The bridge is
// adopted when another process already started it (the ctl
// --set-exit that triggered the reload), so this is normally a
// no-op start. Local/direct need no bridge. With no engine wired
// (tests, a ctl without a data plane) ExitUp reports
// ErrEngineNotWired and this is a no-op.
func (m *Manager) bringUpDefaultExit() error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.bringUpDefaultExitLocked()
}

// RefreshRules recompiles the attached rules store and atomically
// replaces the decision table. With no store attached it is a
// no-op. A compile failure leaves the previous table in place
// and is reported to the caller.
func (m *Manager) RefreshRules() error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.refreshRulesLocked()
}

// refreshRulesLocked is RefreshRules with Manager.mu already held
// (read or write); it builds the replacement engine without
// re-taking the lock (see Reload).
func (m *Manager) refreshRulesLocked() error {
	s := m.rulesStore.Load()
	if s == nil {
		return nil
	}
	table, _, err := s.CompileTable()
	if err != nil {
		return err
	}
	m.table.Store(table)
	m.engine.Store(m.buildEngineLocked())
	return nil
}

// refreshFromModel swaps in the table for a freshly compiled model
// (the Store.Apply path). The model's FINAL is already resolved.
//
// The engine is invalidated, not rebuilt, here: Apply runs inside
// Regen, which the exit-switch path invokes while Manager.mu is
// already held (ApplyCurrentExit), and rebuilding would re-take
// the lock and deadlock. The next Decision rebuilds lazily from
// the new table (the same pattern as SetBuiltinSets), so no
// decision ever sees the stale engine.
func (m *Manager) refreshFromModel(md *rules.Model) {
	if md == nil {
		return
	}
	m.table.Store(&rules.Table{Rules: md.Rules, Final: md.Final})
	m.engine.Store(nil)
}

func (m *Manager) SetBot(token string, admins []int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg.Bot = config.BotConfig{Token: token, Admins: append([]int64(nil), admins...)}
	return m.saveLocked()
}

// SetDefault sets the default exit (the FINAL fallback for unmatched
// foreign traffic): "local"/"direct"/"DIRECT" means direct egress,
// anything else must be a configured exit. It keeps Final in sync
// (DIRECT for local, the exit name otherwise). The single engine
// always runs; this only changes what the fallback catches.
//
// D36: this is now a thin wrapper over SwitchEgress — the only
// switch path. The old body only validated existence, so the
// `5gpn-go set-exit` entry point could make a proxy exit the
// default without either safety gate (domestic rules ready,
// bridge end-to-end verification) and without bringing its bridge
// up. "local" still skips both gates (it routes no foreign traffic
// through a proxy exit).
func (m *Manager) SetDefault(target string) error {
	return m.SwitchEgress(context.Background(), apps.NormalizeTarget(target))
}

// SetDNSUpstreams writes the --set-dns split into the durable
// runtime config (P4/F7): DNS.local_upstream / remote_upstream keep
// the split, DNS.upstream is the merged list kept for display /
// older readers (D29: the DoT race reads the domestic leg, not the
// merged list). The engine is untouched (upstreams are not policy).
func (m *Manager) SetDNSUpstreams(remote, local []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg.DNS.LocalUpstream = append([]string(nil), local...)
	m.cfg.DNS.RemoteUpstream = append([]string(nil), remote...)
	m.cfg.DNS.Upstream = dns.MergeUpstreams(local, remote)
	return m.saveLocked()
}

// SetApp sets one application's egress (5gpn-next SetAppEgress):
// the target is validated, a proxy exit is verified end-to-end
// before the switch (a dead exit must not take over the app --
// the same Gate 2 the default-exit switch uses), the app's
// community lists are pre-fetched failure-tolerated (the Core
// domains work immediately; a failed fetch leaves the lists for
// the background refresh), and the change timestamp is recorded
// in AppsChanged. The engine is invalidated by the save; the
// Bot still signals the gateway reload (fix12 discipline --
// this process may be the Bot, which shares only the file with
// the gateway).
func (m *Manager) SetApp(ctx context.Context, appKey, target string) error {
	app, ok := apps.Get(appKey)
	if !ok {
		return fmt.Errorf("unknown application %q", appKey)
	}
	target = apps.NormalizeTarget(target)
	m.mu.RLock()
	validateErr := egress.ValidateTarget(m.cfg, target)
	m.mu.RUnlock()
	if validateErr != nil {
		return validateErr
	}
	// No mode switch anymore: the single engine always runs, so
	// an app rule takes effect whatever the default exit is.
	// The hooks are snapshotted under RLock (M22) so a concurrent
	// Set* call cannot race the reads below.
	bridgeAddr := m.bridgeAddrResolver()
	switchVerifier := m.switchVerifierFn()
	// verifiedViaBridge records which gate proved the exit: the
	// M20 re-check below only re-resolves the bridge when the
	// bridge was the prover (a switchVerifier-proved exit has
	// no running bridge to re-resolve by design).
	verifiedViaBridge := false
	if target != "" && target != "DIRECT" {
		// Verify the exit end-to-end before switching the app
		// to it (5gpn-next SetAppEgress verifies 8s): the
		// running bridge is tried first; a Bot process with no
		// running bridge proves it through the switchVerifier
		// (fix11 temporary bridge). With neither available (a
		// ctl without a data plane) the engine-wired path is
		// the last line of defence, as in SwitchEgress.
		verified := false
		if bridgeAddr != nil {
			if addr, ok := bridgeAddr(target); ok && addr != "" {
				if err := egress.VerifyEgress(addr, 8*time.Second); err != nil {
					return fmt.Errorf("exit %q verification failed, %s keeps its previous setting: %w", target, app.Name, err)
				}
				verified = true
				verifiedViaBridge = true
			}
		}
		if !verified && switchVerifier != nil {
			exit, err := m.ExitStore().LoadExit(target)
			if err != nil {
				return fmt.Errorf("exit %q cannot be read: %w", target, err)
			}
			vctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			if err := switchVerifier(vctx, exit); err != nil {
				return fmt.Errorf("exit %q verification failed, %s keeps its previous setting: %w", target, app.Name, err)
			}
		}
	}
	// Pre-fetch the app's community lists (30s per list,
	// 5gpn-next SetAppEgress): a failed fetch does not block the
	// setting -- the Core domains take effect immediately and
	// the background refresh (or the next switch) fills the
	// lists in. Only when a fetcher is wired (production); unit
	// tests leave it nil and never touch the network.
	if target != "" {
		if fetchRuleSet := m.fetchRuleSetFn(); fetchRuleSet != nil {
			for _, l := range app.Lists {
				lctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				_, _ = fetchRuleSet(lctx, apps.RuleSetName(l), apps.ListURL(l))
				cancel()
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := egress.ValidateTarget(m.cfg, target); err != nil {
		return err
	}
	// M20: re-check under the write lock, immediately before the
	// save — the exit verified above may have been deleted, or
	// its bridge may have gone away, in the meantime. A named
	// target must still exist, and when a bridge resolver is
	// wired its bridge must still resolve; otherwise the app
	// keeps its previous setting.
	if target != "" && target != "DIRECT" {
		if !m.exits.Exists(target) {
			return fmt.Errorf("exit %q no longer exists, %s keeps its previous setting", target, app.Name)
		}
		if verifiedViaBridge && bridgeAddr != nil {
			if addr, ok := bridgeAddr(target); !ok || addr == "" {
				return fmt.Errorf("exit %q has no running bridge anymore, %s keeps its previous setting", target, app.Name)
			}
		}
	}
	if m.cfg.Apps == nil {
		m.cfg.Apps = map[string]string{}
	}
	if m.cfg.AppsChanged == nil {
		m.cfg.AppsChanged = map[string]int64{}
	}
	if target == "" {
		delete(m.cfg.Apps, appKey)
		delete(m.cfg.AppsChanged, appKey)
	} else {
		m.cfg.Apps[appKey] = target
		m.cfg.AppsChanged[appKey] = time.Now().Unix()
	}
	return m.saveLocked()
}

func (m *Manager) saveLocked() error {
	// Config changed: drop the cached engine so the next Decision
	// rebuilds from the new config.
	m.engine.Store(nil)
	if m.paths.Config == "" {
		return nil
	}
	return m.cfg.Save(m.paths.Config)
}

func clone(in config.Config) config.Config {
	out := in
	if in.PreferIPv4 != nil {
		v := *in.PreferIPv4
		out.PreferIPv4 = &v
	}
	out.Egress = append([]config.EgressConfig(nil), in.Egress...)
	out.Rules = append([]string(nil), in.Rules...)
	out.RuleSets = append([]config.RuleSetConfig(nil), in.RuleSets...)
	out.Apps = map[string]string{}
	for k, v := range in.Apps {
		out.Apps[k] = v
	}
	out.Policy = map[string]string{}
	for k, v := range in.Policy {
		out.Policy[k] = v
	}
	out.AppsChanged = map[string]int64{}
	for k, v := range in.AppsChanged {
		out.AppsChanged[k] = v
	}
	return out
}

func isNotExist(err error) bool { return errors.Is(err, os.ErrNotExist) }

// LocalDNSUpstreams copies only the resolver list on the DNS lookup hot path.
func (m *Manager) LocalDNSUpstreams() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]string(nil), m.cfg.DNS.LocalUpstream...)
}
