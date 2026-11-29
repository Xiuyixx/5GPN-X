package manage

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

func TestEgressLifecycle(t *testing.T) {
	// D36: SetDefault now goes through SwitchEgress, so the test
	// manager must be store-backed (AddExitURI) and the domestic
	// rule sets must be ready, or the switch is refused by gate 1.
	// The whole lifecycle goes through the file-backed methods
	// only (AddExitURI / RenameExit / DeleteExit): the old
	// config-only AddURI / DeleteEgress / RenameEgress were
	// deleted, they bypassed the file store and the switch
	// verification gates.
	cacheDir := filepath.Join(t.TempDir(), "rulesets")
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	seedBuiltinCache(t, cacheDir, "example.cn\n", "10.0.0.0/8\n")
	m, _ := newTestManager(t)
	m.SetBuiltinSets(ruleset.LoadBuiltinSetsCached(ruleset.NewFetcher(cacheDir)).Sets)
	if !m.Engine().DomesticRulesReady() {
		t.Fatal("test setup: domestic rules must be ready")
	}
	ctx := context.Background()
	info, err := m.AddExitURI("WTT", "socks5://node.example:1080")
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "WTT" {
		t.Fatal(info.Name)
	}
	if err := m.SetDefault("WTT"); err != nil {
		t.Fatal(err)
	}
	if err := m.RenameExit(ctx, "WTT", "WTT2"); err != nil {
		t.Fatal(err)
	}
	if m.Snapshot().Final != "WTT2" {
		t.Fatal("default not renamed")
	}
	// Deleting the active exit switches to local first and
	// succeeds (unlike the deleted config-only DeleteEgress,
	// which refused an active exit while leaving it the
	// default on disk).
	if err := m.DeleteExit(ctx, "WTT2"); err != nil {
		t.Fatal(err)
	}
	if m.ExitStore().Exists("WTT2") {
		t.Fatal("WTT2 still on disk after delete")
	}
	if got := m.Snapshot(); got.Final != "DIRECT" || got.DefaultExit != "local" {
		t.Fatalf("after deleting the active exit: final %q default %q, want DIRECT / local", got.Final, got.DefaultExit)
	}
	if cur, err := m.ExitStore().CurrentExit(); err != nil || cur != egress.Local {
		t.Fatalf("current exit after deleting the active exit = %q (err %v), want local", cur, err)
	}
	// Deleting an unknown exit is an error.
	if err := m.DeleteExit(ctx, "WTT2"); err == nil {
		t.Fatal("deleting an unknown exit accepted")
	}
	// A non-active exit deletes cleanly too.
	if _, err := m.AddExitURI("WTT3", "socks5://node.example:1080"); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteExit(ctx, "WTT3"); err != nil {
		t.Fatal(err)
	}
	if m.ExitStore().Exists("WTT3") {
		t.Fatal("WTT3 still on disk after delete")
	}
}
