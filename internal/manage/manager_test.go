package manage

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

func TestManagerUsesOneStatePath(t *testing.T) {
	// D36: SetDefault now goes through SwitchEgress, so the exit
	// must live in the exit store (AddExitURI) and the domestic
	// rule sets must be ready — a config-only Egress entry no
	// longer switches.
	cacheDir := filepath.Join(t.TempDir(), "rulesets")
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	seedBuiltinCache(t, cacheDir, "example.cn\n", "10.0.0.0/8\n")
	m, _ := newTestManager(t)
	m.SetBuiltinSets(ruleset.LoadBuiltinSetsCached(ruleset.NewFetcher(cacheDir)).Sets)
	if !m.Engine().DomesticRulesReady() {
		t.Fatal("test setup: domestic rules must be ready")
	}
	if _, err := m.AddExitURI("WTT", "socks5://node.example:1080"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetDefault("WTT"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetApp(context.Background(), "chatgpt", "DIRECT"); err != nil {
		t.Fatal(err)
	}
	if d := m.Decision("chatgpt", "api.openai.com"); d.Action != "proxy" || d.Egress != "DIRECT" {
		t.Fatalf("decision: %#v", d)
	}
	if d := m.Decision("", "example.net"); d.Action != "WTT" {
		t.Fatalf("fallback: %#v", d)
	}
}

func TestManagerRejectsInvalidChanges(t *testing.T) {
	m := New(config.Default(), "")
	if err := m.SetApp(context.Background(), "unknown", "DIRECT"); err == nil {
		t.Fatal("unknown app accepted")
	}
	if err := m.SetDefault("missing"); err == nil {
		t.Fatal("unknown egress accepted")
	}
}
