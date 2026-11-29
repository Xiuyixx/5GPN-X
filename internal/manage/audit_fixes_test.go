package manage

// Regression tests for the audit fixes (M14–M18, M20, M22).
// Each test pins the failure the audit found, not just the happy
// path: the operation must fail loudly and leave the previous
// state (files, rules, config, engine) intact.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
)

// M14: deleting the active exit when the switch to local fails
// must fail and leave the exit (and current-exit) untouched.
func TestAuditDeleteExitFailsWhenLocalSwitchFails(t *testing.T) {
	s, _ := newTestStore(t)
	mustAddURI(t, s, "jp1", testSSURI)
	eng := &mockEngine{}
	s.SetEngine(eng)
	if _, _, err := s.ApplyCurrentExit(context.Background(), "jp1"); err != nil {
		t.Fatalf("setup switch to jp1: %v", err)
	}
	eng.applyErr = errors.New("apply boom")
	if err := s.DeleteExit(context.Background(), "jp1"); err == nil {
		t.Fatal("DeleteExit of the active exit must fail when the switch to local fails")
	} else if !strings.Contains(err.Error(), "switch to local") {
		t.Fatalf("DeleteExit error = %q, want it to report the failed switch to local", err)
	}
	if !s.Exists("jp1") {
		t.Fatal("failed DeleteExit must not delete the exit files")
	}
	cur, err := s.CurrentExit()
	if err != nil {
		t.Fatal(err)
	}
	if cur != "jp1" {
		t.Fatalf("current exit after failed DeleteExit = %q, want jp1", cur)
	}
}

// M15: when the store delete fails, Manager.DeleteExit must
// restore the rules it dropped and the app splits it cleared.
func TestAuditManagerDeleteExitRestoresRulesAndAppsOnFailure(t *testing.T) {
	m, dir := newTestManager(t)
	if _, err := m.AddExitURI("jp1", testSSURI); err != nil {
		t.Fatal(err)
	}
	eng := &mockEngine{removeErr: errors.New("bridge still listening")}
	m.SetExitEngine(eng)
	rulesPath := m.ExitStore().Paths().RulesFile
	if err := os.WriteFile(rulesPath, []byte("DOMAIN-SUFFIX,example.com,proxy:jp1\nFINAL,direct\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A direct in-memory edit is fine here: the test pins the
	// Manager's own rollback of state it mutated.
	if m.cfg.Apps == nil {
		m.cfg.Apps = map[string]string{}
	}
	if m.cfg.AppsChanged == nil {
		m.cfg.AppsChanged = map[string]int64{}
	}
	m.cfg.Apps["chatgpt"] = "jp1"
	m.cfg.AppsChanged["chatgpt"] = 123
	if err := m.DeleteExit(context.Background(), "jp1"); err == nil {
		t.Fatal("DeleteExit must fail when the bridge cannot be reclaimed")
	} else if !strings.Contains(err.Error(), "bridge still listening") {
		t.Fatalf("DeleteExit error = %q, want the bridge failure", err)
	}
	// The rules the delete dropped first must be back.
	data, err := os.ReadFile(filepath.Join(dir, "rules.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "proxy:jp1") {
		t.Fatalf("rules after failed DeleteExit = %q, want the proxy:jp1 line restored", string(data))
	}
	if got := m.Snapshot().Apps["chatgpt"]; got != "jp1" {
		t.Fatalf("app split after failed DeleteExit = %q, want jp1", got)
	}
	if !m.ExitStore().Exists("jp1") {
		t.Fatal("failed DeleteExit must not delete the exit")
	}
}

// M16: the exit store's rules-file guard must acquire the routing
// flock (a counting lock proves it is taken), and a held flock
// must actually serialise the guard (DeleteExit blocks until the
// lock is released, then proceeds).
func TestAuditRoutingLockTakenByRulesGuard(t *testing.T) {
	s, _ := newTestStore(t)
	mustAddURI(t, s, "jp1", testSSURI)
	calls := 0
	s.SetRoutingLock(func() (func(), error) {
		calls++
		return func() {}, nil
	})
	if err := s.DeleteExit(context.Background(), "jp1"); err != nil {
		t.Fatalf("DeleteExit: %v", err)
	}
	if calls == 0 {
		t.Fatal("DeleteExit's rules guard never acquired the routing lock")
	}
}

func TestAuditRoutingLockSerialisesRulesGuard(t *testing.T) {
	s, dir := newTestStore(t)
	mustAddURI(t, s, "jp1", testSSURI)
	rs := &rules.Store{LockFile: filepath.Join(dir, "routing.lock")}
	s.SetRoutingLock(rs.Lock)
	unlock, err := rs.Lock()
	if err != nil {
		t.Fatalf("hold routing lock: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- s.DeleteExit(context.Background(), "jp1") }()
	select {
	case err := <-done:
		t.Fatalf("DeleteExit proceeded while the routing lock was held (err=%v)", err)
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("DeleteExit after lock release: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("DeleteExit did not proceed after the routing lock was released")
	}
	if s.Exists("jp1") {
		t.Fatal("DeleteExit must have removed jp1 once the lock was released")
	}
}

// M17: a failed reload must restore the pre-reload config,
// default exit and engine — not just the rule table.
func TestAuditReloadRestoresConfigOnFailure(t *testing.T) {
	tree := newD21Tree(t, "smart")
	m := tree.mgr
	m.SetRulesStore(tree.store)
	if err := m.RefreshRules(); err != nil {
		t.Fatalf("RefreshRules: %v", err)
	}
	snap := m.Snapshot()
	eng := m.Engine()
	// Another process changed the shared config on disk; the
	// reload would pick it up — but the rules file is broken,
	// so the reload must fail and the in-memory config must
	// stay exactly as it was.
	cfgPath := filepath.Join(tree.dir, "conf", "5gpn-go.json")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Apps == nil {
		cfg.Apps = map[string]string{}
	}
	cfg.Apps["chatgpt"] = "DIRECT"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tree.store.RulesPath, []byte("BOGUS,,\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err == nil {
		t.Fatal("Reload with a broken rules file must fail")
	}
	got := m.Snapshot()
	if got.Apps["chatgpt"] != "" {
		t.Fatalf("config after failed Reload carries chatgpt=%q, want the pre-reload config (no app split)", got.Apps["chatgpt"])
	}
	if got.Final != snap.Final || got.DefaultExit != snap.DefaultExit {
		t.Fatalf("config after failed Reload = final %q default %q, want %q / %q", got.Final, got.DefaultExit, snap.Final, snap.DefaultExit)
	}
	if m.Engine() != eng {
		t.Fatal("engine after failed Reload is not the pre-reload engine")
	}
	if d := m.Decision("", "telegram.org"); d.Rule != "RULE-SET,telegram,proxy" {
		t.Fatalf("after failed Reload: Decision(telegram.org) = %+v, want the previous table", d)
	}
}

// M18a: when the config file did not exist before the save, a
// failed saveAndReloadLocked must remove the file the save just
// created (not leave the new bytes on disk while memory rolls
// back), via the atomic write helper for the existing-file case.
func TestAuditSaveAndReloadRemovesNewConfigOnFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "5gpn-go.json")
	m := New(config.Default(), path)
	prev := m.Snapshot()
	m.SetRuntimeReloader(func() error { return errors.New("registry boom") })
	m.mu.Lock()
	m.cfg.Final = "smart"
	err := m.saveAndReloadLocked(prev)
	m.mu.Unlock()
	if err == nil {
		t.Fatal("saveAndReloadLocked with a failing reloader must fail")
	}
	if got := m.Snapshot().Final; got != prev.Final {
		t.Fatalf("config must roll back to %q, got %q", prev.Final, got)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("config file must not exist after rollback of a previously-missing file (stat err=%v)", err)
	}
}

// failLocalApplyEngine is a mockEngine whose Apply fails only for
// the local switch: the forward switch to a named exit succeeds,
// the rollback switch back to local fails.
type failLocalApplyEngine struct{ mockEngine }

func (e *failLocalApplyEngine) Apply(_ context.Context, name string) error {
	if name == egress.Local {
		return errors.New("apply local boom")
	}
	return nil
}

// M18b: when the save fails AND the store rollback fails,
// ApplyCurrentExit must surface the rollback failure instead of
// swallowing it.
func TestAuditApplyCurrentExitSurfacesRollbackFailure(t *testing.T) {
	m, _ := newTestManager(t)
	if _, err := m.AddExitURI("jp1", testSSURI); err != nil {
		t.Fatal(err)
	}
	m.SetExitEngine(&failLocalApplyEngine{})
	m.SetRuntimeReloader(func() error { return errors.New("registry boom") })
	if _, _, err := m.ApplyCurrentExit(context.Background(), "jp1"); err == nil {
		t.Fatal("ApplyCurrentExit with a failing reloader must fail")
	} else if !strings.Contains(err.Error(), "also failed") {
		t.Fatalf("ApplyCurrentExit error = %q, want the rollback failure surfaced", err)
	}
	if got := m.Snapshot().DefaultExit; got != "local" {
		t.Fatalf("config DefaultExit after failed switch = %q, want local (rolled back)", got)
	}
}

// M20 (Bot path): an exit that passes Gate 2 and then dies before
// the switch lands must be refused by the re-verification.
func TestAuditSwitchRecheckRefusesExitThatDiesAfterGate(t *testing.T) {
	m := readyManager(t)
	calls := 0
	m.SetSwitchVerifier(func(context.Context, *egress.Exit) error {
		calls++
		if calls == 1 {
			return nil
		}
		return errors.New("bridge died")
	})
	if _, _, err := m.SwitchEgressFull(context.Background(), "node1"); err == nil {
		t.Fatal("switch must be refused when the re-verification fails")
	} else if !strings.Contains(err.Error(), "verification failed") {
		t.Fatalf("switch error = %q, want a verification failure", err)
	}
	if calls != 2 {
		t.Fatalf("switchVerifier calls = %d, want 2 (gate + re-check)", calls)
	}
	cur, err := m.ExitStore().CurrentExit()
	if err != nil {
		t.Fatal(err)
	}
	if cur != egress.Local {
		t.Fatalf("current exit after refused switch = %q, want local", cur)
	}
}

// M20 (SetApp): an exit deleted after verification but before the
// save must not take over the app. The deletion is driven from
// the pre-fetch hook, which runs after verification and before
// the final locked save — the production interleaving, made
// deterministic.
func TestAuditSetAppRefusesExitDeletedAfterVerification(t *testing.T) {
	m := readyManager(t)
	m.SetSwitchVerifier(func(context.Context, *egress.Exit) error { return nil })
	m.SetFetchRuleSet(func(context.Context, string, string) (string, error) {
		// Simulate the exit vanishing mid-switch: drop its
		// files so Exists fails at the final re-check.
		_ = os.Remove(m.ExitStore().Paths().TypeFile("node1"))
		_ = os.Remove(m.ExitStore().Paths().YAMLFile("node1"))
		return "", nil
	})
	if err := m.SetApp(context.Background(), "chatgpt", "node1"); err == nil {
		t.Fatal("SetApp must refuse an exit that vanished after verification")
	} else if !strings.Contains(err.Error(), "no longer exists") {
		t.Fatalf("SetApp error = %q, want the vanished-exit refusal", err)
	}
	if got := m.Snapshot().Apps["chatgpt"]; got != "" {
		t.Fatalf("app split after refused SetApp = %q, want unset", got)
	}
}

// M22: hammering the hook setters concurrently with hook reads
// must not race (run under -race: any unsynchronised read fails
// the test run).
func TestAuditHookSettersRaceFree(t *testing.T) {
	m := readyManager(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			m.SetSwitchVerifier(func(context.Context, *egress.Exit) error { return nil })
			m.SetSwitchVerifier(nil)
			m.SetBridgeAddrResolver(func(string) (string, bool) { return "", false })
			m.SetBridgeAddrResolver(nil)
			m.SetFetchRuleSet(func(context.Context, string, string) (string, error) { return "", nil })
			m.SetFetchRuleSet(nil)
			m.SetProbeRemote("127.0.0.1:9")
			m.SetProbeRemote("")
		}
	}()
	for i := 0; i < 50; i++ {
		_, _ = m.TestEgress(context.Background(), "node1")
	}
	<-done
}
