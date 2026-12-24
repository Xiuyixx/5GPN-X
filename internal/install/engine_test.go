package install

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
)

// fakeMihomoScript is the same shell-script stub the process
// package tests use (see internal/dataplane/process/stub_test.go):
// version prints a version, check validates the config file, run
// sleeps until SIGTERM. It never touches the network; the real
// mihomo binary is only exercised on the server.
const fakeMihomoScript = `#!/bin/sh
cfg=""
case "$1" in
  -v)
    echo "Mihomo Meta v${FAKE_VERSION:-1.19.35} linux amd64"
    echo "Environment: go1.27.4 linux/amd64"
    echo "Tags: with_gvisor,with_quic,with_clash_api"
    exit 0
    ;;
  -t)
    shift
    while [ $# -gt 0 ]; do
      case "$1" in
        -f) cfg="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    if [ -z "$cfg" ] || [ ! -f "$cfg" ]; then
      echo "FATAL: config file not found: $cfg" >&2
      exit 1
    fi
    if grep -q BAD_CONFIG "$cfg" 2>/dev/null; then
      echo "FATAL: invalid config: bad field at line 1" >&2
      exit 1
    fi
    exit 0
    ;;
  -d)
    shift
    while [ $# -gt 0 ]; do
      case "$1" in
        -f) cfg="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    echo "mihomo starting with config $cfg"
    echo "INFO: socks inbound listening" >&2
    if [ -n "$cfg" ] && grep -q CRASH_ON_RUN "$cfg" 2>/dev/null; then
      echo "FATAL: outbound dial failed: connection refused" >&2
      exit 3
    fi
    case "${FAKE_RUN_MODE:-stay}" in
      crash)
        echo "FATAL: outbound dial failed: connection refused" >&2
        exit 3
        ;;
      exit0)
        exit 0
        ;;
      *)
        trap 'exit 0' TERM INT
        while :; do sleep 0.2; done
        ;;
    esac
    ;;
  *)
    echo "unknown command: $1" >&2
    exit 2
    ;;
esac
`

const testSSURI = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@10.0.0.1:8388#Tokyo"

func writeStub(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "mihomo")
	if err := os.WriteFile(path, []byte(fakeMihomoScript), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// testBridgeManager builds a process.Manager backed by the stub,
// with registration-gate validation skipped (the stub listens on no
// SOCKS port, so a real end-to-end probe cannot succeed).
func testBridgeManager(t *testing.T) *process.Manager {
	t.Helper()
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mgr := process.NewManager(process.Config{
		BinaryPath:  writeStub(t, binDir),
		ConfigDir:   filepath.Join(dir, "mihomo"),
		LogDir:      filepath.Join(dir, "log"),
		StopTimeout: 2 * time.Second,
		GracePeriod: 100 * time.Millisecond,
	})
	mgr.WithValidator(func(ctx context.Context, inst *process.Instance) error { return nil })
	t.Cleanup(func() {
		for _, inst := range mgr.List() {
			_ = inst.Stop()
		}
	})
	return mgr
}

func testExitStore(t *testing.T) *manage.ExitStore {
	t.Helper()
	dir := t.TempDir()
	s := manage.NewExitStore(manage.ExitPaths{
		ExitsDir:     filepath.Join(dir, "exits"),
		WireGuardDir: filepath.Join(dir, "wg"),
		ConfDir:      filepath.Join(dir, "conf"),
		RulesFile:    filepath.Join(dir, "rules.conf"),
	})
	if err := s.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddExitURI("tokyo", testSSURI); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMihomoEngineUpRegistersDialerAndProber(t *testing.T) {
	ctx := context.Background()
	mgr := testBridgeManager(t)
	registry := egress.NewRegistry()
	engine := NewMihomoEngine(mgr, registry)
	store := testExitStore(t)
	exit, err := store.LoadExit("tokyo")
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Up(ctx, exit); err != nil {
		t.Fatalf("Up = %v", err)
	}
	addr, ok := engine.SocksAddr("tokyo")
	if !ok || addr == "" {
		t.Fatalf("SocksAddr = %q, %v", addr, ok)
	}
	if _, ok := registry.Get("tokyo"); !ok {
		t.Error("Up should register a SOCKS5 dialer in the registry")
	}
	// The bridge config was written to the configured ConfigDir.
	if _, err := os.Stat(filepath.Join(mgr.ConfigDir(), "tokyo.yaml")); err != nil {
		t.Errorf("bridge config missing: %v", err)
	}
	// Up is idempotent: a second Up re-registers the dialer without
	// starting a second instance.
	if err := engine.Up(ctx, exit); err != nil {
		t.Fatalf("second Up = %v", err)
	}
	addr2, _ := engine.SocksAddr("tokyo")
	if addr2 != addr {
		t.Errorf("second Up changed the SOCKS address: %q -> %q", addr, addr2)
	}
	// Down stops the instance but keeps its config and port.
	if err := engine.Down(ctx, exit); err != nil {
		t.Fatalf("Down = %v", err)
	}
	if inst, ok := mgr.Get("tokyo"); !ok || inst.Running() {
		t.Error("Down should stop the instance")
	}
	if _, err := os.Stat(filepath.Join(mgr.ConfigDir(), "tokyo.yaml")); err != nil {
		t.Errorf("Down should keep the bridge config: %v", err)
	}
	// Up after Down restarts the same instance.
	if err := engine.Up(ctx, exit); err != nil {
		t.Fatalf("Up after Down = %v", err)
	}
	if inst, ok := mgr.Get("tokyo"); !ok || !inst.Running() {
		t.Error("Up after Down should restart the instance")
	}
}

// Regression: a bridge whose config file vanished while the
// instance stayed registered must be recoverable by Up. The
// config is a derived artifact (Add regenerates it from the exit
// definition); Start only reads it, so a missing config made
// every switch back to that exit fail its SIGHUP reload and
// silently roll back to the previous exit (the 02:56 "switch to
// WTT has no effect" root cause: the config was gone, the reload
// failed, the gateway kept FINAL=DIRECT while the files already
// said WTT). Up now drops the stale registration and re-Adds,
// regenerating the config.
func TestMihomoEngineUpRegeneratesMissingConfig(t *testing.T) {
	ctx := context.Background()
	mgr := testBridgeManager(t)
	registry := egress.NewRegistry()
	engine := NewMihomoEngine(mgr, registry)
	store := testExitStore(t)
	exit, err := store.LoadExit("tokyo")
	if err != nil {
		t.Fatal(err)
	}
	// Bring the bridge up (writes the config), then stop it
	// (Down keeps the config, like the switch-to-local path).
	if err := engine.Up(ctx, exit); err != nil {
		t.Fatalf("Up = %v", err)
	}
	configPath := filepath.Join(mgr.ConfigDir(), "tokyo.yaml")
	if _, err := os.Stat(configPath); err != nil {
		t.Fatalf("bridge config missing after Up: %v", err)
	}
	if err := engine.Down(ctx, exit); err != nil {
		t.Fatalf("Down = %v", err)
	}
	// Simulate the vanished config: delete the file while the
	// instance stays registered (the 02:56 state).
	if err := os.Remove(configPath); err != nil {
		t.Fatal(err)
	}
	if _, ok := mgr.Get("tokyo"); !ok {
		t.Fatal("instance should still be registered after Down")
	}
	// Up must regenerate the config and restart the bridge,
	// not fail with "config ... no such file".
	if err := engine.Up(ctx, exit); err != nil {
		t.Fatalf("Up with missing config = %v (want success via re-Add)", err)
	}
	if _, err := os.Stat(configPath); err != nil {
		t.Errorf("Up should have regenerated the bridge config: %v", err)
	}
	if inst, ok := mgr.Get("tokyo"); !ok || !inst.Running() {
		t.Error("Up with missing config should restart the bridge")
	}
	if _, ok := registry.Get("tokyo"); !ok {
		t.Error("Up with missing config should re-register the dialer")
	}
}

// M27: an adopted bridge that moves to a new port must have its
// gateway dialer re-registered — otherwise the gateway keeps
// dialing the old port.
func TestMihomoEngineOnSocksAddrChanged(t *testing.T) {
	mgr := testBridgeManager(t)
	registry := egress.NewRegistry()
	engine := NewMihomoEngine(mgr, registry)
	store := testExitStore(t)
	exit, err := store.LoadExit("tokyo")
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Up(context.Background(), exit); err != nil {
		t.Fatalf("Up = %v", err)
	}
	oldAddr, _ := engine.SocksAddr("tokyo")
	if oldAddr == "" {
		t.Fatal("Up should register a SOCKS address")
	}
	newAddr := "127.0.0.1:29999"
	if newAddr == oldAddr {
		t.Skip("test port coincides with the bridge port; pick another")
	}
	// Simulate the adopted-port hook firing.
	engine.OnSocksAddrChanged("tokyo", newAddr)
	d, ok := registry.Get("tokyo")
	if !ok {
		t.Fatal("OnSocksAddrChanged should keep a dialer registered")
	}
	sd, ok := d.(*egress.SOCKS5Dialer)
	if !ok {
		t.Fatalf("dialer = %T, want *egress.SOCKS5Dialer", d)
	}
	if sd.Upstream() != newAddr {
		t.Errorf("dialer upstream = %q, want %q (old %q)", sd.Upstream(), newAddr, oldAddr)
	}
	// Empty address / nil registry are no-ops, not panics.
	engine.OnSocksAddrChanged("tokyo", "")
	if sd2, _ := registry.Get("tokyo"); sd2.(*egress.SOCKS5Dialer).Upstream() != newAddr {
		t.Error("empty address must not re-register the dialer")
	}
	noReg := NewMihomoEngine(testBridgeManager(t), nil)
	noReg.OnSocksAddrChanged("tokyo", newAddr)
}

func TestMihomoEngineApply(t *testing.T) {
	ctx := context.Background()
	engine := NewMihomoEngine(testBridgeManager(t), egress.NewRegistry())
	// local / direct need no bridge and no loader.
	for _, name := range []string{"", "local", "direct", "DIRECT"} {
		if err := engine.Apply(ctx, name); err != nil {
			t.Errorf("Apply(%q) = %v", name, err)
		}
	}
	// "smart" is not an exit anymore: Apply refuses it.
	if err := engine.Apply(ctx, "smart"); err == nil {
		t.Error("Apply(smart) should fail")
	}
	// Anything else needs a loader.
	if err := engine.Apply(ctx, "tokyo"); err == nil {
		t.Error("Apply without a loader should fail")
	}
	// With the store loader wired, Apply brings the exit up.
	store := testExitStore(t)
	engine.LoadExit = func(ctx context.Context, name string) (*egress.Exit, error) {
		return store.LoadExit(name)
	}
	if err := engine.Apply(ctx, "tokyo"); err != nil {
		t.Fatalf("Apply(tokyo) = %v", err)
	}
	if _, ok := engine.SocksAddr("tokyo"); !ok {
		t.Error("Apply should have started the tokyo bridge")
	}
}

func TestMihomoEngineApplyUnderStoreLock(t *testing.T) {
	// Regression: the exit store calls engine.Apply while
	// holding its own lock, so a LoadExit wired straight to the
	// same store deadlocks every named exit switch. The
	// production wiring (NewRuntime and 5gpn-ctl) loads through
	// a fresh store over the same paths instead — this test
	// proves a full switch completes through that wiring.
	ctx := context.Background()
	store := testExitStore(t) // pre-seeds a "tokyo" ss exit
	engine := NewMihomoEngine(testBridgeManager(t), egress.NewRegistry())
	paths := store.Paths()
	engine.LoadExit = func(ctx context.Context, name string) (*egress.Exit, error) {
		return manage.NewExitStore(paths).LoadExit(name)
	}
	store.SetEngine(engine)
	store.SetProber(engine.Prober())
	done := make(chan error, 1)
	go func() {
		_, _, err := store.ApplyCurrentExit(ctx, "tokyo")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ApplyCurrentExit(tokyo) = %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("ApplyCurrentExit(tokyo) deadlocked (no return in 30s)")
	}
	if got, _ := store.CurrentExit(); got != "tokyo" {
		t.Errorf("current exit = %q, want tokyo", got)
	}
	// And back to local, which also goes through engine.Apply.
	done = make(chan error, 1)
	go func() {
		_, _, err := store.ApplyCurrentExit(ctx, "local")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ApplyCurrentExit(local) = %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("ApplyCurrentExit(local) deadlocked (no return in 30s)")
	}
}

func TestMihomoEngineRouterIsNoop(t *testing.T) {
	engine := NewMihomoEngine(testBridgeManager(t), egress.NewRegistry())
	// A legacy router-typed exit has no bridge instance: Up/Down
	// are no-ops (the policy engine lives in the gateway, not in
	// mihomo).
	if err := engine.Up(context.Background(), &egress.Exit{Name: "smart", Type: egress.TypeRouter}); err != nil {
		t.Errorf("Up(router) = %v, want nil", err)
	}
	if err := engine.Down(context.Background(), &egress.Exit{Name: "smart", Type: egress.TypeRouter}); err != nil {
		t.Errorf("Down(router) = %v, want nil", err)
	}
	err := engine.Up(context.Background(), nil)
	if err == nil {
		t.Error("Up(nil) should fail")
	}
	// Down on an unknown exit is a no-op (exits.sh exit_down
	// semantics), and Down on a direct exit is a no-op.
	if err := engine.Down(context.Background(), &egress.Exit{Name: "ghost", Type: "shadowsocks"}); err != nil {
		t.Errorf("Down(unknown) = %v", err)
	}
	if err := engine.Down(context.Background(), &egress.Exit{Name: "d", Type: egress.TypeDirect}); err != nil {
		t.Errorf("Down(direct) = %v", err)
	}
}

// fakeProber returns a canned state; it distinguishes "the bridge
// prober delegated to me" from "the instance prober answered".
type fakeProber struct {
	state egress.ProbeState
	calls int
}

func (f *fakeProber) Probe(ctx context.Context, host string, port int) egress.ProbeState {
	f.calls++
	return f.state
}

func TestBridgeProberDelegatesAndFallsBack(t *testing.T) {
	ctx := context.Background()
	engine := NewMihomoEngine(testBridgeManager(t), egress.NewRegistry())
	fallback := &fakeProber{state: egress.ProbeUP}
	engine.Prober().WithFallback(fallback)
	store := testExitStore(t)
	exit, err := store.LoadExit("tokyo")
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Up(ctx, exit); err != nil {
		t.Fatal(err)
	}
	// The registered endpoint (10.0.0.1:8388) is probed through the
	// bridge instance, not the fallback: the stub listens on no
	// SOCKS port, so the instance prober reports DOWN and the
	// fallback is never called.
	st := engine.Prober().Probe(ctx, "10.0.0.1", 8388)
	if st != egress.ProbeDOWN && st != egress.ProbeTimeout {
		t.Errorf("registered endpoint probe = %v, want DOWN/TIMEOUT from the instance prober", st)
	}
	if fallback.calls != 0 {
		t.Errorf("fallback called %d times for a registered endpoint", fallback.calls)
	}
	// An unregistered endpoint falls back to the direct prober.
	st = engine.Prober().Probe(ctx, "203.0.113.9", 443)
	if st != egress.ProbeUP {
		t.Errorf("unregistered endpoint probe = %v, want the fallback's UP", st)
	}
	if fallback.calls != 1 {
		t.Errorf("fallback calls = %d, want 1", fallback.calls)
	}
}

func TestBridgeProberNilFallback(t *testing.T) {
	p := NewBridgeProber().WithFallback(nil)
	if p == nil {
		t.Fatal("WithFallback(nil) should restore the DirectProber, not nil the prober")
	}
}

func TestMihomoEngineRemoveStopsAndDeletesConfig(t *testing.T) {
	// N2 (b): --del-exit must stop the bridge AND delete its
	// bridge config, and drop the dialer/prober registrations,
	// so a deleted exit leaves nothing behind. Down alone keeps
	// the config for a later Up — Remove is the delete path.
	ctx := context.Background()
	mgr := testBridgeManager(t)
	registry := egress.NewRegistry()
	engine := NewMihomoEngine(mgr, registry)
	store := testExitStore(t)
	exit, err := store.LoadExit("tokyo")
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Up(ctx, exit); err != nil {
		t.Fatalf("Up = %v", err)
	}
	configPath := filepath.Join(mgr.ConfigDir(), "tokyo.yaml")
	if _, err := os.Stat(configPath); err != nil {
		t.Fatalf("bridge config missing before Remove: %v", err)
	}
	if err := engine.Remove(ctx, exit); err != nil {
		t.Fatalf("Remove = %v", err)
	}
	if _, ok := mgr.Get("tokyo"); ok {
		t.Fatal("removed instance must be unregistered")
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatal("bridge config must be deleted by Remove")
	}
	if _, ok := registry.Get("tokyo"); ok {
		t.Fatal("dialer must be unregistered by Remove")
	}
	// Removing again (no bridge at all) is a no-op, not an error.
	if err := engine.Remove(ctx, exit); err != nil {
		t.Fatalf("second Remove = %v, want nil", err)
	}
	// Direct/router exits never had a bridge: no-op as well.
	if err := engine.Remove(ctx, &egress.Exit{Name: "d", Type: egress.TypeDirect}); err != nil {
		t.Fatalf("Remove(direct) = %v", err)
	}
}
