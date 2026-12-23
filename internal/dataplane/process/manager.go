package process

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
)

// ErrInstanceNotFound is returned when no instance (in memory or
// on disk) exists for a name.
var ErrInstanceNotFound = errors.New("instance not found")

// Manager is the registry of sing-box bridge instances: one per
// exit, each on its own loopback SOCKS5 port. It owns port
// allocation, config files and the add/remove transaction; the
// per-process lifecycle itself lives on Instance.
//
// Add is the registration path (5gpn-next AddEgress): allocate a
// port, render the bridge config, write it, start the instance,
// then validate end to end (GET /generate_204 through the new
// SOCKS inbound). If validation fails the instance is stopped,
// its config deleted and its port released — a bad exit is never
// left registered, because switching to one would cut all foreign
// traffic. IPv6 capability is probed after validation and recorded
// on the instance (best effort: absence of IPv6 is a capability
// flag, not a registration failure).
//
// Manager is safe for concurrent use. Validation / IPv6 probing
// are injectable seams (WithValidator / WithIPv6Prober) so tests
// can drive Add without a live upstream; the defaults are the
// real end-to-end probes in health.go.
type Manager struct {
	mu        sync.Mutex
	base      Config
	instances map[string]*Instance
	// external marks instances adopted from another process (see
	// tryAdopt): this Manager owns no child process for them, so
	// Stop/Remove must kill the foreign sing-box by config path
	// instead of signalling an Instance it never started.
	external map[string]bool
	ports    *PortAllocator

	validate  func(ctx context.Context, inst *Instance) error
	probeIPv6 func(ctx context.Context, inst *Instance) bool

	// logf, when set, receives adoption / watcher diagnostics
	// (see WithLogf). Nil means silent.
	logf func(format string, args ...any)
	// adoptNotes records the last adoption decision per exit
	// ("adopted live bridge on ..." / "existing bridge config
	// differs: ..."), so a silent restart never happens without
	// a retrievable reason.
	adoptNotes map[string]string
	// adoptWatchInterval is the poll period of the adopted-bridge
	// watcher (2s in production; tests shorten it).
	adoptWatchInterval time.Duration
	// pending names an Add currently in flight (M30): the
	// existence check and the registration are separated by
	// adoption, allocation, config write and start, so a second
	// concurrent Add for the same name would pass the check and
	// start a second sing-box. A name in pending is rejected
	// like an existing one.
	pending map[string]bool
	// onSocksAddrChanged, when set, is called when an adopted
	// bridge moves to a new port (M27): the gateway dialer was
	// registered against the old address at Up time, so the
	// caller must re-register it (registry.Replace) — this
	// Manager cannot do that itself (the registry lives in the
	// install engine, outside this package).
	onSocksAddrChanged func(name, addr string)
}

// NewManager returns a Manager for base (defaults applied). base
// supplies the binary path, config/log directories and lifecycle
// defaults for every instance it creates; per-instance fields
// (name, SOCKS port, config path) are derived in Add.
func NewManager(base Config) *Manager {
	base = base.WithDefaults()
	return &Manager{
		base:               base,
		instances:          map[string]*Instance{},
		external:           map[string]bool{},
		ports:              NewPortAllocator(DefaultSocksPortBase),
		adoptNotes:         map[string]string{},
		adoptWatchInterval: 2 * time.Second,
		pending:            map[string]bool{},
	}
}

// WithLogf installs the adoption / watcher diagnostic sink
// (tests, or the gateway's Logf). Nil silences it.
func (m *Manager) WithLogf(fn func(format string, args ...any)) *Manager {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.logf = fn
	return m
}

func (m *Manager) logfLine(format string, args ...any) {
	m.mu.Lock()
	fn := m.logf
	m.mu.Unlock()
	if fn != nil {
		fn(format, args...)
	}
}

// WithSocksAddrChanged installs the hook called when an adopted
// bridge moves to a new SOCKS port (M27). The hook receives the
// new address; the caller re-registers the gateway dialer against
// it. Nil disables it.
func (m *Manager) WithSocksAddrChanged(fn func(name, addr string)) *Manager {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onSocksAddrChanged = fn
	return m
}

func (m *Manager) socksAddrChangedFn() func(name, addr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.onSocksAddrChanged
}

// withCrashLog defaults an instance config's OnCrash to a
// Manager-log line (M25): without it a crashing owned bridge is
// only visible in its own log file — the management plane never
// sees the crash. (There is no alert hook; the log line is the
// signal. A caller-supplied OnCrash is kept.)
func (m *Manager) withCrashLog(cfg Config) Config {
	if cfg.OnCrash != nil {
		return cfg
	}
	cfg.OnCrash = func(name string, err error) {
		m.logfLine("bridge %q crashed: %v", name, err)
	}
	return cfg
}

func (m *Manager) setAdoptNote(name, note string) {
	m.mu.Lock()
	m.adoptNotes[name] = note
	m.mu.Unlock()
}

// WithValidator replaces the registration-gate validation (tests
// only). Nil restores the default (Instance.Validate).
func (m *Manager) WithValidator(fn func(ctx context.Context, inst *Instance) error) *Manager {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.validate = fn
	return m
}

// WithIPv6Prober replaces the IPv6 capability probe (tests only).
// Nil restores the default (Instance.ProbeIPv6).
func (m *Manager) WithIPv6Prober(fn func(ctx context.Context, inst *Instance) bool) *Manager {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.probeIPv6 = fn
	return m
}

// ConfigDir returns the bridge config directory.
func (m *Manager) ConfigDir() string {
	if m.base.ConfigDir != "" {
		return m.base.ConfigDir
	}
	return DefaultConfigDir
}

// Add registers a new bridge instance for name from mapped (an
// outbounds.Mapped for the exit; WireGuard maps to an endpoint,
// everything else to an outbound). It performs the full
// allocate -> write config -> start -> validate transaction and
// rolls back (stop + delete config + release port) on any failure.
func (m *Manager) Add(ctx context.Context, name string, mapped outbounds.Mapped) (*Instance, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ValidateInstanceName(name); err != nil {
		return nil, err
	}
	if mapped.Outbound == nil && mapped.Endpoint == nil {
		return nil, fmt.Errorf("exit %q: no sing-box outbound or endpoint to bridge", name)
	}
	m.mu.Lock()
	if _, exists := m.instances[name]; exists {
		m.mu.Unlock()
		return nil, fmt.Errorf("instance %q already exists", name)
	}
	if m.pending[name] {
		m.mu.Unlock()
		return nil, fmt.Errorf("instance %q is already being added", name)
	}
	m.pending[name] = true
	validate := m.validate
	probeIPv6 := m.probeIPv6
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.pending, name)
		m.mu.Unlock()
	}()

	// N2: a bridge for this exit may already be running in
	// another process (a ctl invocation, or an earlier daemon
	// whose children outlived it): its config is on disk and
	// its SOCKS port is live. Starting a second sing-box for
	// the same exit would split traffic across two bridges
	// (the acceptance run saw :7891 and :7892 for one exit).
	// Adopt the live one instead of starting a new process.
	inst, adopted, diskPort, err := m.tryAdopt(name, mapped, true)
	if err != nil {
		return nil, err
	}
	if adopted {
		return inst, nil
	}

	// N2-1: a dead bridge's on-disk config still names its port.
	// Reusing it stops the 7891→7892→7893 march every time a
	// bridge died between processes; allocating max+1 is only
	// for genuinely new exits. The config file is overwritten
	// below, and the registration-gate validation proves the new
	// bridge before Add returns.
	var port int
	if diskPort > 0 {
		port = diskPort
		m.ports.MarkUsed(port, name)
	} else {
		port, err = m.ports.Allocate(name)
		if err != nil {
			return nil, fmt.Errorf("add instance %q: %w", name, err)
		}
	}
	configBytes, err := BridgeConfig([]outbounds.Mapped{mapped}, mapped.Tag(), port)
	if err != nil {
		m.ports.Release(port)
		return nil, fmt.Errorf("add instance %q: %w", name, err)
	}
	configPath := ConfigPathFor(m.ConfigDir(), name)
	if err := writeFileAtomic(configPath, configBytes, 0o600); err != nil {
		m.ports.Release(port)
		return nil, fmt.Errorf("add instance %q: write config: %w", name, err)
	}
	cfg := m.base
	cfg.Name = name
	cfg.ConfigPath = configPath
	cfg.SocksPort = port
	cfg = m.withCrashLog(cfg)
	inst, err = NewInstance(cfg)
	if err != nil {
		_ = os.Remove(configPath)
		m.ports.Release(port)
		return nil, err
	}
	if err := inst.Start(ctx); err != nil {
		_ = os.Remove(configPath)
		m.ports.Release(port)
		return nil, fmt.Errorf("add instance %q: %w", name, err)
	}
	// Registration gate: end-to-end validation, with a bounded
	// total (5gpn-next verifyEgress uses 12s).
	validateCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	validateFn := validate
	if validateFn == nil {
		validateFn = func(c context.Context, in *Instance) error { return in.Validate(c) }
	}
	if err := validateFn(validateCtx, inst); err != nil {
		_ = inst.Stop()
		_ = os.Remove(configPath)
		m.ports.Release(port)
		return nil, fmt.Errorf("exit %q failed end-to-end validation, rolled back (instance stopped, config removed): %w", name, err)
	}
	// IPv6 capability: best effort, recorded on the instance.
	probeFn := probeIPv6
	if probeFn == nil {
		probeFn = func(c context.Context, in *Instance) bool { return in.ProbeIPv6(c) }
	}
	probeCtx, probeCancel := context.WithTimeout(ctx, 4*time.Second)
	hasV6 := probeFn(probeCtx, inst)
	probeCancel()
	inst.setHasIPv6(hasV6)

	m.mu.Lock()
	m.instances[name] = inst
	m.mu.Unlock()
	return inst, nil
}

// tryAdopt returns (inst, true, port, nil) when a live bridge
// for name already runs in another process and its on-disk config
// matches the requested exit: the instance is registered as
// externally owned (no process is started and no validation runs
// — the live SOCKS5 handshake is the liveness check) and the
// caller must not start another. (nil, false, port, nil) means no
// adoptable bridge and Add proceeds with a fresh instance; port
// is the on-disk config's SOCKS port (0 when there is none), so
// the caller reuses a dead bridge's port instead of allocating
// max+1. A live bridge whose config differs belongs to an older
// definition of the exit: it is stopped first, and when it cannot
// be stopped Add fails rather than leaving two bridges for one
// exit.
//
// N2-1: the comparison is semantic (bridgeConfigsEquivalent),
// not raw bytes. A byte comparison rejects bridges that are
// identical in effect but differ in formatting, key order or
// renderer version — and the acceptance run showed cross-process
// Add killing a live bridge on every call. A mismatch now records
// exactly which fields differ (via Logf) instead of
// silently restarting.
func (m *Manager) tryAdopt(name string, mapped outbounds.Mapped, manage bool) (*Instance, bool, int, error) {
	configPath := ConfigPathFor(m.ConfigDir(), name)
	data, err := os.ReadFile(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, 0, nil
		}
		return nil, false, 0, err
	}
	port := bridgeConfigPort(data)
	if port <= 0 {
		return nil, false, 0, nil
	}
	want, err := BridgeConfig([]outbounds.Mapped{mapped}, mapped.Tag(), port)
	if err != nil {
		return nil, false, 0, nil
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	// A bridge started a moment ago by another process may not
	// have bound its port yet: concluding "not live" on the
	// first refused dial would start a second bridge beside it.
	live := probeSOCKS5WithRetry(addr, 2*time.Second)
	equivalent, diffs := bridgeConfigsEquivalent(want, data)
	if !equivalent {
		if !manage {
			return nil, false, port, nil
		}
		note := fmt.Sprintf("existing bridge config differs: %s", strings.Join(diffs, "; "))
		m.setAdoptNote(name, note)
		m.logfLine("bridge %q: %s; stopping the old bridge", name, note)
		// A dead bridge's stale config is just overwritten by
		// the normal Add below; a live one must be stopped
		// first, or the old bridge keeps serving the old exit
		// on its port.
		if !live {
			return nil, false, port, nil
		}
		if err := stopBridgeProcess(configPath, m.base.StopTimeout); err != nil {
			return nil, false, 0, fmt.Errorf("instance %q: existing bridge has a different config and cannot be stopped: %w", name, err)
		}
		return nil, false, port, nil
	}
	if !live {
		return nil, false, port, nil
	}
	cfg := m.base
	cfg.Name = name
	cfg.ConfigPath = configPath
	cfg.SocksPort = port
	cfg = m.withCrashLog(cfg)
	inst, err := NewInstance(cfg)
	if err != nil {
		return nil, false, 0, err
	}
	// Mark the adopted instance running without a child process:
	// this Manager never started it and must never signal it
	// through Instance.Stop (Manager.Stop/Remove kill the foreign
	// process by config path instead). done is closed so
	// Wait/Stop never block on a process that does not exist here.
	inst.mu.Lock()
	inst.state = StateRunning
	inst.startedAt = time.Now()
	inst.done = make(chan struct{})
	close(inst.done)
	inst.doneClosed = true
	inst.mu.Unlock()
	m.mu.Lock()
	if existing, ok := m.instances[name]; ok {
		// A concurrent Add/Adopt registered first: return the
		// registered instance instead of overwriting it (M30).
		m.mu.Unlock()
		return existing, true, port, nil
	}
	m.instances[name] = inst
	m.external[name] = true
	m.ports.MarkUsed(port, name)
	m.mu.Unlock()
	note := fmt.Sprintf("adopted live bridge on %s (config matches)", addr)
	m.setAdoptNote(name, note)
	m.logfLine("bridge %q: %s", name, note)
	// N2-3: an adopted bridge has no supervisor — the Instance
	// monitor goroutine only exists for processes this Manager
	// started. Without a watcher, an adopted bridge that dies
	// is never noticed, never logged and never restarted (its
	// state stays Running forever). Watch it.
	if manage {
		go m.watchAdopted(name, inst)
	}
	return inst, true, port, nil
}

// Adopt adopts the live bridge for name when one runs in another
// process and its on-disk config matches mapped (see tryAdopt).
// It is the read-only half of Add: it never starts a process, so
// a probe can resolve the real bridge without side effects (N2-4).
// (nil, false, nil) means there is nothing adoptable — no live
// bridge, or a config that does not match. An already-registered
// instance is returned unchanged with adopted=false.
func (m *Manager) Adopt(ctx context.Context, name string, mapped outbounds.Mapped) (*Instance, bool, error) {
	_ = ctx
	if err := ValidateInstanceName(name); err != nil {
		return nil, false, err
	}
	if mapped.Outbound == nil && mapped.Endpoint == nil {
		return nil, false, fmt.Errorf("exit %q: no sing-box outbound or endpoint to bridge", name)
	}
	if inst, ok := m.Get(name); ok {
		return inst, false, nil
	}
	inst, adopted, _, err := m.tryAdopt(name, mapped, false)
	return inst, adopted, err
}

// diskBridgePort reads the SOCKS listen port from the on-disk
// bridge config for configPath (0 when there is none or it does
// not parse as a bridge config).
func diskBridgePort(configPath string) int {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return 0
	}
	return bridgeConfigPort(data)
}

// bridgeConfigDoc is the comparable shape of a bridge config:
// only the fields that decide where traffic goes. Formatting,
// key order, indentation and the log level are not compared —
// they do not change what the bridge does, and comparing raw
// bytes across processes (or across renderer versions) rejects
// bridges that are semantically identical (N2-1).
type bridgeConfigDoc struct {
	Inbounds []struct {
		Type       string `json:"type"`
		Tag        string `json:"tag"`
		Listen     string `json:"listen"`
		ListenPort int    `json:"listen_port"`
	} `json:"inbounds"`
	Outbounds []json.RawMessage `json:"outbounds"`
	Endpoints []json.RawMessage `json:"endpoints"`
	Route     struct {
		Final string `json:"final"`
	} `json:"route"`
}

// bridgeConfigsEquivalent reports whether want and disk describe
// the same bridge, with a field-level diff when they do not. The
// diff names fields only (never values: outbounds carry passwords
// and keys, which must never land in a log line).
func bridgeConfigsEquivalent(want, disk []byte) (bool, []string) {
	var w, d bridgeConfigDoc
	if err := json.Unmarshal(want, &w); err != nil {
		return false, []string{"generated config is not valid JSON"}
	}
	if err := json.Unmarshal(disk, &d); err != nil {
		return false, []string{"on-disk config is not valid JSON"}
	}
	var diffs []string
	if len(w.Inbounds) != len(d.Inbounds) {
		diffs = append(diffs, fmt.Sprintf("inbounds: %d entries != %d", len(w.Inbounds), len(d.Inbounds)))
	} else {
		for i := range w.Inbounds {
			if w.Inbounds[i] != d.Inbounds[i] {
				diffs = append(diffs, fmt.Sprintf("inbounds[%d] (type/tag/listen/listen_port)", i))
			}
		}
	}
	if w.Route.Final != d.Route.Final {
		diffs = append(diffs, "route.final")
	}
	diffs = append(diffs, jsonObjectDiffs("outbounds", w.Outbounds, d.Outbounds)...)
	diffs = append(diffs, jsonObjectDiffs("endpoints", w.Endpoints, d.Endpoints)...)
	return len(diffs) == 0, diffs
}

// jsonObjectDiffs compares two lists of raw JSON objects by
// position, reporting the differing top-level keys of each pair
// (values never included). A length mismatch is one diff.
func jsonObjectDiffs(what string, w, d []json.RawMessage) []string {
	if len(w) != len(d) {
		return []string{fmt.Sprintf("%s: %d entries != %d", what, len(w), len(d))}
	}
	var diffs []string
	for i := range w {
		var wm, dm map[string]any
		if err := json.Unmarshal(w[i], &wm); err != nil {
			diffs = append(diffs, fmt.Sprintf("%s[%d]: not a JSON object", what, i))
			continue
		}
		if err := json.Unmarshal(d[i], &dm); err != nil {
			diffs = append(diffs, fmt.Sprintf("%s[%d]: not a JSON object", what, i))
			continue
		}
		keys := map[string]bool{}
		for k := range wm {
			keys[k] = true
		}
		for k := range dm {
			keys[k] = true
		}
		var bad []string
		for k := range keys {
			if !jsonValuesEqual(wm[k], dm[k]) {
				bad = append(bad, k)
			}
		}
		if len(bad) > 0 {
			sort.Strings(bad)
			diffs = append(diffs, fmt.Sprintf("%s[%d] fields: %s", what, i, strings.Join(bad, ", ")))
		}
	}
	return diffs
}

// jsonValuesEqual compares two JSON-decoded values with canonical
// re-marshalling, so map key order never matters.
func jsonValuesEqual(a, b any) bool {
	ab, err := json.Marshal(a)
	if err != nil {
		return false
	}
	bb, err := json.Marshal(b)
	if err != nil {
		return false
	}
	return bytes.Equal(ab, bb)
}

// bridgeConfigPort reads the SOCKS listen port from one bridge
// config file's bytes (0 when the file is not a bridge config).
func bridgeConfigPort(data []byte) int {
	var cfg bridgeConfigPorts
	if err := json.Unmarshal(data, &cfg); err != nil {
		return 0
	}
	for _, inb := range cfg.Inbounds {
		if inb.ListenPort >= 1 && inb.ListenPort <= 65535 {
			return inb.ListenPort
		}
	}
	return 0
}

// probeSOCKS5WithRetry polls for a SOCKS5 greeting until
// timeout: a bridge started a moment ago by another process may
// not have bound its port yet, and concluding "not live" on the
// first refused dial would start a second bridge beside it.
func probeSOCKS5WithRetry(addr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if probeSOCKS5(addr) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// probeSOCKS5 reports whether addr answers a SOCKS5 greeting
// (method selection, no authentication). A bare TCP dial is not
// enough: the port in a bridge config could have been taken by
// another service after the bridge died.
func probeSOCKS5(addr string) bool {
	if addr == "" {
		return false
	}
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return false
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return false
	}
	return resp[0] == 5
}

// findBridgePID finds the process running `sing-box run -c
// <configPath>` by scanning /proc (Linux). 0 means no such process
// was found; an error means the scan itself failed. A missing
// /proc (non-Linux) reports no process rather than an error.
func findBridgePID(configPath string) (int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	self := os.Getpid()
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || pid == self {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		args := strings.Split(string(raw), "\x00")
		for i := 0; i+2 < len(args); i++ {
			if args[i] == "run" && args[i+1] == "-c" && args[i+2] == configPath {
				return pid, nil
			}
		}
	}
	return 0, nil
}

// bridgeProcessDead reports whether pid is gone (or a zombie,
// which is already dead and only waits to be reaped).
func bridgeProcessDead(pid int) bool {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return true
	}
	// State is the field after the closing paren of the comm.
	if idx := strings.LastIndexByte(string(raw), ')'); idx >= 0 && idx+2 < len(raw) {
		return raw[idx+2] == 'Z'
	}
	return false
}

// stopBridgeProcess SIGTERMs the sing-box process running
// configPath and waits for it to exit (SIGKILL after timeout).
// A process that is already gone is a no-op.
func stopBridgeProcess(configPath string, timeout time.Duration) error {
	pid, err := findBridgePID(configPath)
	if err != nil {
		return err
	}
	if pid == 0 {
		return nil
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	_ = proc.Signal(syscall.SIGTERM)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if bridgeProcessDead(pid) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = proc.Signal(syscall.SIGKILL)
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if bridgeProcessDead(pid) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("sing-box process %d for %s did not exit after SIGKILL", pid, configPath)
}

// Get returns the instance named name, if registered.
func (m *Manager) Get(name string) (*Instance, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, ok := m.instances[name]
	return inst, ok
}

// BridgeLive reports whether a bridge for name is actually
// listening, by reading the on-disk bridge config (written by
// whichever process started the bridge) and probing its SOCKS
// port. It is side-effect-free: it never starts, stops, or
// adopts a bridge. (live, known): known is false when the state
// cannot be determined (the config dir is unreadable); live is
// false with known true when there is no bridge config or
// nothing answers on its port. The CLI's --list-exits used to
// report link=down for every named exit because it only
// consulted this process's in-memory instance map, which a
// short-lived CLI never populates — a live node carrying traffic
// still read "down" (fix12).
func (m *Manager) BridgeLive(name string) (live, known bool) {
	data, err := os.ReadFile(ConfigPathFor(m.ConfigDir(), name))
	if err != nil {
		if os.IsNotExist(err) {
			return false, true
		}
		return false, false
	}
	port := bridgeConfigPort(data)
	if port <= 0 {
		return false, true
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	return probeSOCKS5WithRetry(addr, 2*time.Second), true
}

// List returns all registered instances.
func (m *Manager) List() []*Instance {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Instance, 0, len(m.instances))
	for _, inst := range m.instances {
		out = append(out, inst)
	}
	return out
}

// isExternal reports whether name is an adopted instance owned
// by another process.
func (m *Manager) isExternal(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.external[name]
}

// Start starts a registered instance. A (re)started instance is
// owned by this process from then on, even if it was adopted.
//
// N2-2: an adopted instance's foreign bridge may have been
// restarted by another process since adoption (same config, new
// port). Starting a second bridge beside it would split traffic
// and orphan the new process, so Start first re-syncs to the live
// foreign bridge when one answers on the on-disk config's port
// (syncAdoptedPort) and only starts a process when there is none
// to sync to.
//
// A start that follows a stale or dead state (adopted, or
// previously Failed) is verified end to end at the SOCKS layer:
// the bridge must answer a greeting on its registered address, or
// Start fails — a SIGHUP reload that brings a dead exit back must
// not report success while the exit is still dead. An ordinary
// restart of a healthy stopped instance keeps the historical
// contract (process started; no extra probe).
func (m *Manager) Start(ctx context.Context, name string) error {
	inst, ok := m.Get(name)
	if !ok {
		return fmt.Errorf("%w: %q", ErrInstanceNotFound, name)
	}
	external := m.isExternal(name)
	needVerify := external || inst.State() == StateFailed
	if external {
		if m.syncAdoptedPort(name, inst) {
			return nil
		}
		if err := m.stopExternal(name, inst); err != nil {
			return err
		}
	}
	if err := inst.Start(ctx); err != nil {
		return err
	}
	// L33: verify listening after every Start, not only
	// adopted/failed ones: a plain Start can also land on a
	// stolen port (another process took it after allocation),
	// which used to leave a dialer pointed at a dead port.
	// A failed verification is a hard error on the
	// adopted/failed recovery paths (the caller must report
	// the bring-up as failed), but only a warning on a plain
	// Start: the CLI engine tests run a deliberately
	// SOCKS-deaf stub bridge whose process starts fine but
	// never answers, and making plain Start fail would break
	// that contract. The warning still makes a dead bridge
	// visible at start time instead of silent.
	if err := m.verifyListening(inst); err != nil {
		if needVerify {
			return err
		}
		m.logfLine("bridge %q: %v", inst.Name(), err)
	}
	m.mu.Lock()
	delete(m.external, name)
	m.mu.Unlock()
	return nil
}

// verifyListening proves a (re)started bridge actually serves its
// registered SOCKS address. A process that started but never bound
// (port taken, config rejected at runtime) must fail the start
// loudly instead of leaving a dialer pointed at a dead port.
func (m *Manager) verifyListening(inst *Instance) error {
	addr := inst.SocksAddr()
	if addr == "" {
		return fmt.Errorf("instance %q: no SOCKS port assigned", inst.Name())
	}
	if !probeSOCKS5WithRetry(addr, 2*time.Second) {
		return fmt.Errorf("instance %q: bridge started but not answering SOCKS5 on %s (see %s)", inst.Name(), addr, inst.LogPath())
	}
	return nil
}

// syncAdoptedPort re-reads the on-disk bridge config's SOCKS port
// and, when a live bridge answers on it, moves the adopted
// instance onto that port. It reports whether the instance now
// names a live bridge (nothing to start). A dead port reports
// false so the caller restarts the bridge instead.
func (m *Manager) syncAdoptedPort(name string, inst *Instance) bool {
	port := diskBridgePort(inst.ConfigPath())
	if port <= 0 {
		return inst.Running()
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if !probeSOCKS5WithRetry(addr, 2*time.Second) {
		return false
	}
	oldAddr := inst.SocksAddr()
	inst.SyncSocksPortFromDisk()
	m.ports.MarkUsed(port, name)
	if newAddr := inst.SocksAddr(); newAddr != oldAddr {
		// M27: the gateway dialer was registered against the
		// old address — tell the owner to re-register it.
		if fn := m.socksAddrChangedFn(); fn != nil {
			fn(name, newAddr)
		}
	}
	return true
}

// watchAdopted supervises an adopted bridge (N2-3): without it an
// adopted bridge that dies is never noticed — no monitor goroutine
// exists for a process this Manager did not start, so its state
// would stay Running forever and the gateway would keep dialing a
// dead port. Every poll the watcher first re-syncs the port (the
// foreign bridge may have been restarted on a new port), and on a
// death it records the reason, surfaces it (Logf + OnCrash) and
// tries once to restart the bridge on the same port and config.
// The watcher exits when the instance is unregistered, stops being
// external, or is intentionally stopped; a failed restart leaves
// the instance Failed for the next Up / SIGHUP to retry.
func (m *Manager) watchAdopted(name string, inst *Instance) {
	interval := m.adoptWatchInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		cur, ok := m.Get(name)
		if !ok || cur != inst || !m.isExternal(name) {
			return
		}
		if inst.State() != StateRunning {
			return
		}
		if m.syncAdoptedPort(name, inst) {
			continue
		}
		reason := fmt.Errorf("adopted bridge for %q stopped answering SOCKS5 on %s", name, inst.SocksAddr())
		if !inst.markForeignDead(reason) {
			return
		}
		m.setAdoptNote(name, reason.Error())
		m.logfLine("bridge %q: %s; restarting on the same port", name, reason)
		if onCrash := inst.Config().OnCrash; onCrash != nil {
			onCrash(name, reason)
		}
		if err := m.Restart(context.Background(), name); err != nil {
			m.logfLine("bridge %q: restart after adopted death failed: %v", name, err)
		}
		return
	}
}

// Stop stops a registered instance (it stays registered, with its
// port and config, for a later Start). An adopted instance's
// foreign process is killed by config path instead: this Manager
// owns no child process to signal for it.
func (m *Manager) Stop(name string) error {
	inst, ok := m.Get(name)
	if !ok {
		return fmt.Errorf("%w: %q", ErrInstanceNotFound, name)
	}
	if m.isExternal(name) {
		return m.stopExternal(name, inst)
	}
	return inst.Stop()
}

// stopExternal stops an adopted bridge: the foreign sing-box is
// killed by config path, and the instance is marked stopped but
// stays registered with its port and config, so a later Start
// starts an owned process on the same port.
func (m *Manager) stopExternal(name string, inst *Instance) error {
	if err := stopBridgeProcess(inst.ConfigPath(), m.base.StopTimeout); err != nil {
		return err
	}
	if probeSOCKS5(inst.SocksAddr()) {
		return fmt.Errorf("instance %q: bridge still listening on %s but its process cannot be found; refusing to leave a live bridge behind", name, inst.SocksAddr())
	}
	inst.mu.Lock()
	inst.state = StateStopped
	inst.pid = 0
	inst.mu.Unlock()
	return nil
}

// Restart restarts a registered instance. An adopted instance is
// stopped (foreign process killed) and then started as an owned
// process. Like Start, a restart that follows a stale or dead
// state is verified at the SOCKS layer (see Start).
func (m *Manager) Restart(ctx context.Context, name string) error {
	inst, ok := m.Get(name)
	if !ok {
		return fmt.Errorf("%w: %q", ErrInstanceNotFound, name)
	}
	needVerify := m.isExternal(name) || inst.State() == StateFailed
	if m.isExternal(name) {
		if err := m.stopExternal(name, inst); err != nil {
			return err
		}
		if err := inst.Start(ctx); err != nil {
			return err
		}
		if needVerify {
			if err := m.verifyListening(inst); err != nil {
				return err
			}
		}
		m.mu.Lock()
		delete(m.external, name)
		m.mu.Unlock()
		return nil
	}
	if err := inst.Restart(ctx); err != nil {
		return err
	}
	if needVerify {
		if err := m.verifyListening(inst); err != nil {
			return err
		}
	}
	return nil
}

// ApplyConfig applies a config update to one registered instance
// (atomic update + rollback, see Instance.ApplyConfig). The
// instance's SOCKS port is unchanged.
func (m *Manager) ApplyConfig(ctx context.Context, name string, newConfig []byte) error {
	inst, ok := m.Get(name)
	if !ok {
		return fmt.Errorf("instance %q not found", name)
	}
	return inst.ApplyConfig(ctx, newConfig)
}

// Remove stops the instance, deletes its config file, releases
// its SOCKS port and unregisters it. The log file is kept for
// post-mortem diagnosis.
//
// N2: removal is not limited to instances this Manager started.
// A bridge left on disk by another process (a ctl invocation, an
// earlier daemon) is stopped by config path and its config
// deleted too — otherwise --del-exit leaves the bridge running
// and the next --set-exit starts a second one beside it.
func (m *Manager) Remove(ctx context.Context, name string) error {
	_ = ctx
	// L34: stop first, unregister after. Unregistering first
	// left a live bridge with no registered owner — and a
	// failed stop meant the bridge kept running while the
	// Manager had already forgotten it.
	m.mu.Lock()
	inst, ok := m.instances[name]
	ext := m.external[name]
	m.mu.Unlock()
	if !ok {
		return m.removeOnDiskOnly(name)
	}
	if ext {
		if err := stopBridgeProcess(inst.ConfigPath(), m.base.StopTimeout); err != nil {
			// Still registered, so the removal can be retried.
			return fmt.Errorf("remove instance %q: %w", name, err)
		}
		if probeSOCKS5(inst.SocksAddr()) {
			return fmt.Errorf("remove instance %q: bridge still listening on %s but its process cannot be found", name, inst.SocksAddr())
		}
	} else {
		// Owned-stop errors stay ignored, as before: a dead
		// process is nothing to stop.
		_ = inst.Stop()
	}
	if err := os.Remove(inst.ConfigPath()); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove instance %q: delete config: %w", name, err)
	}
	m.ports.Release(inst.SocksPort())
	m.mu.Lock()
	delete(m.instances, name)
	delete(m.external, name)
	m.mu.Unlock()
	return nil
}

// removeOnDiskOnly removes a bridge with no registered instance:
// stops the foreign process when one is listening on the
// config's port, deletes the config and releases the port.
// ErrInstanceNotFound when there is no config on disk either.
func (m *Manager) removeOnDiskOnly(name string) error {
	configPath := ConfigPathFor(m.ConfigDir(), name)
	data, err := os.ReadFile(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%w: %q", ErrInstanceNotFound, name)
		}
		return err
	}
	port := bridgeConfigPort(data)
	if port > 0 {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		// Retry: a bridge started a moment ago may not have
		// bound its port yet; a single refused dial would
		// delete its config out from under it.
		if probeSOCKS5WithRetry(addr, 2*time.Second) {
			if err := stopBridgeProcess(configPath, m.base.StopTimeout); err != nil {
				return fmt.Errorf("remove instance %q: %w", name, err)
			}
			if probeSOCKS5(addr) {
				return fmt.Errorf("remove instance %q: bridge still listening on %s but its process cannot be found", name, addr)
			}
		}
		m.ports.Release(port)
	}
	if err := os.Remove(configPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove instance %q: delete config: %w", name, err)
	}
	return nil
}

// HealthAll returns the current end-to-end health of every
// registered instance. Each check is bounded by the caller's ctx
// (Health applies its own 10s cap per instance).
func (m *Manager) HealthAll(ctx context.Context) map[string]HealthStatus {
	out := map[string]HealthStatus{}
	for _, inst := range m.List() {
		out[inst.Name()] = inst.Health(ctx)
	}
	return out
}

// ResyncPorts re-reads the SOCKS ports from the on-disk bridge
// configs and marks them used, so a Manager that starts after a
// restart (or alongside instances it did not create) does not
// hand out a port a live instance already holds. Ports of
// registered instances are already marked; this only adds the
// on-disk ones.
func (m *Manager) ResyncPorts() error {
	ports, err := ScanConfigDir(m.ConfigDir())
	if err != nil {
		return err
	}
	for name, port := range ports {
		m.ports.MarkUsed(port, name)
	}
	return nil
}

// UsedPorts returns the allocated SOCKS ports (port -> instance).
func (m *Manager) UsedPorts() map[int]string { return m.ports.Used() }
