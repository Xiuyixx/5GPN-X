package manage

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
)

// fix11: the whole exit section rewritten per 5gpn-next.
// The user could not switch back to local (the Bot's list had no
// local entry), a dead node became default (the Bot's switch
// skipped verification), and the switch never reached the
// gateway's data plane (no reload signal). These tests pin the
// fixes at the Manager level; the Bot-level tests live in
// internal/bot/fix11_test.go.

func TestFix11NamesIncludeLocal(t *testing.T) {
	m, _ := newTestManager(t)
	if _, err := m.AddExitURI("node1", testSSURI); err != nil {
		t.Fatal(err)
	}
	names, err := m.ExitStore().Names()
	if err != nil {
		t.Fatal(err)
	}
	if len(names) == 0 || names[0] != egress.Local {
		t.Fatalf("Names() = %v, want local first", names)
	}
	found := false
	for _, n := range names {
		if n == "node1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Names() = %v, want node1 listed", names)
	}
	// ListExits must still have exactly one local row (it
	// prepends its own; Names() must not duplicate it).
	infos, err := m.ExitStore().ListExits()
	if err != nil {
		t.Fatal(err)
	}
	local := 0
	for _, info := range infos {
		if info.Name == egress.Local {
			local++
		}
	}
	if local != 1 {
		t.Fatalf("ListExits local rows = %d, want 1 (%v)", local, infos)
	}
}

func TestFix11SwitchToDeadProxyRefusedBySwitchVerifier(t *testing.T) {
	m := readyManager(t)
	// The Bot process wires the fix10 temp-bridge verifier here;
	// a dead node fails it. The switch must be refused and the
	// current exit must stay local.
	m.SetSwitchVerifier(func(ctx context.Context, exit *egress.Exit) error {
		return fmt.Errorf("node unreachable")
	})
	if _, _, err := m.SwitchEgressFull(context.Background(), "node1"); err == nil {
		t.Fatal("switch to a dead proxy must be refused")
	} else if !strings.Contains(err.Error(), "verification failed") {
		t.Fatalf("refusal = %q, want a verification failure", err)
	}
	cur, err := m.ExitStore().CurrentExit()
	if err != nil {
		t.Fatal(err)
	}
	if cur != egress.Local {
		t.Fatalf("current exit = %q after refused switch, want local", cur)
	}
}

func TestFix11SwitchToProxyThenLocalBringsBridgeDown(t *testing.T) {
	m := readyManager(t)
	eng := &mockEngine{}
	m.SetExitEngine(eng)
	m.SetSwitchVerifier(func(context.Context, *egress.Exit) error { return nil })
	if err := m.SwitchEgress(context.Background(), "node1"); err != nil {
		t.Fatalf("switch to node1: %v", err)
	}
	if len(eng.ups) != 1 || eng.ups[0] != "node1" {
		t.Fatalf("engine ups = %v, want [node1]", eng.ups)
	}
	// Switching back to local is always allowed (no Gate 1 /
	// Gate 2) and must bring the proxy bridge down.
	if err := m.SwitchEgress(context.Background(), "local"); err != nil {
		t.Fatalf("switch to local: %v", err)
	}
	cur, err := m.ExitStore().CurrentExit()
	if err != nil {
		t.Fatal(err)
	}
	if cur != egress.Local {
		t.Fatalf("current exit = %q, want local", cur)
	}
	if len(eng.downs) != 1 || eng.downs[0] != "node1" {
		t.Fatalf("engine downs = %v, want [node1]", eng.downs)
	}
}

func TestFix11ReloadToLocalStopsUnusedBridge(t *testing.T) {
	// The Bot switch signals the gateway (SIGHUP); the
	// gateway's reload must stop the old default's bridge when
	// the default moved away and no rule still references it.
	m := readyManager(t)
	eng := &mockEngine{}
	m.SetExitEngine(eng)
	m.SetSwitchVerifier(func(context.Context, *egress.Exit) error { return nil })
	if err := m.SwitchEgress(context.Background(), "node1"); err != nil {
		t.Fatalf("switch to node1: %v", err)
	}
	if len(eng.ups) != 1 {
		t.Fatalf("engine ups = %v, want [node1]", eng.ups)
	}
	// Simulate the Bot's switch-to-local: the file changes,
	// the gateway reloads.
	confDir := filepath.Dir(m.paths.Config)
	if err := os.WriteFile(filepath.Join(confDir, "current-exit"), []byte("local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload to local: %v", err)
	}
	if len(eng.downs) != 1 || eng.downs[0] != "node1" {
		t.Fatalf("engine downs after Reload to local = %v, want [node1]", eng.downs)
	}
}

func TestFix11DeleteDefaultFallsBackToLocal(t *testing.T) {
	m := readyManager(t)
	m.SetSwitchVerifier(func(context.Context, *egress.Exit) error { return nil })
	if err := m.SwitchEgress(context.Background(), "node1"); err != nil {
		t.Fatalf("switch to node1: %v", err)
	}
	if err := m.DeleteExit(context.Background(), "node1"); err != nil {
		t.Fatalf("DeleteExit(node1): %v", err)
	}
	cur, err := m.ExitStore().CurrentExit()
	if err != nil {
		t.Fatal(err)
	}
	if cur != egress.Local {
		t.Fatalf("current exit after deleting the default = %q, want local", cur)
	}
	// Deleting local is refused.
	if err := m.DeleteExit(context.Background(), "local"); err == nil {
		t.Fatal("deleting local must be refused")
	}
}

func TestFix11TestEgressViaSwitchVerifier(t *testing.T) {
	m := readyManager(t)
	// No bridgeAddr in this process (a Bot process): without a
	// switch verifier there is no bridge to test.
	if _, err := m.TestEgress(context.Background(), "node1"); err == nil {
		t.Fatal("TestEgress with no bridge must fail")
	}
	// With the verifier wired, the test proves the exit through
	// a temporary bridge and reports latency.
	m.SetSwitchVerifier(func(context.Context, *egress.Exit) error { return nil })
	if _, err := m.TestEgress(context.Background(), "node1"); err != nil {
		t.Fatalf("TestEgress via switch verifier: %v", err)
	}
	// A failing verifier is a real failure, not "no bridge".
	m.SetSwitchVerifier(func(context.Context, *egress.Exit) error {
		return fmt.Errorf("node unreachable")
	})
	if _, err := m.TestEgress(context.Background(), "node1"); err == nil {
		t.Fatal("TestEgress with a failing verifier must fail")
	}
}

func TestFix11ExitIPContract(t *testing.T) {
	m, _ := newTestManager(t)
	// Local: either a valid IPv4 egress IP or an error with no
	// IP -- never a wrong IP, and never a panic when the probe
	// cannot reach the echo service.
	ip, err := m.ExitIP(context.Background())
	if err != nil {
		if ip != "" {
			t.Fatalf("ExitIP error with ip = %q, want empty", ip)
		}
		return
	}
	if parsed := net.ParseIP(ip); parsed == nil || parsed.To4() == nil {
		t.Fatalf("ExitIP = %q, want a valid IPv4 or an error", ip)
	}
	// A current exit that does not exist is an error, not a
	// silently returned server IP.
	confDir := filepath.Dir(m.paths.Config)
	if err := os.WriteFile(filepath.Join(confDir, "current-exit"), []byte("ghost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if ip, err := m.ExitIP(context.Background()); err == nil {
		t.Fatalf("ExitIP for a missing exit = %q, want an error", ip)
	}
}
