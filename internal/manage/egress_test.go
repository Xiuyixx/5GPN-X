package manage

import (
	"path/filepath"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

func TestEgressLifecycle(t *testing.T) {
	// D36: SetDefault now goes through SwitchEgress, so the test
	// manager must be store-backed (AddExitURI, not the
	// config-only AddURI) and the domestic rule sets must be
	// ready, or the switch is refused by gate 1.
	cacheDir := filepath.Join(t.TempDir(), "rulesets")
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	seedBuiltinCache(t, cacheDir, "example.cn\n", "10.0.0.0/8\n")
	m, _ := newTestManager(t)
	m.SetBuiltinSets(ruleset.LoadBuiltinSetsCached(ruleset.NewFetcher(cacheDir)).Sets)
	if !m.Engine().DomesticRulesReady() {
		t.Fatal("test setup: domestic rules must be ready")
	}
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
	if err := m.RenameEgress("WTT", "WTT2"); err != nil {
		t.Fatal(err)
	}
	if m.Snapshot().Final != "WTT2" {
		t.Fatal("default not renamed")
	}
	if err := m.DeleteEgress("WTT2"); err == nil {
		t.Fatal("active deletion accepted")
	}
	if err := m.SetDefault("DIRECT"); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteEgress("WTT2"); err != nil {
		t.Fatal(err)
	}
}
