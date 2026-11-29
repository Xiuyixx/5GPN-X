package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
)

// fix14: the Bot process never loaded the cached builtin rule
// sets — only the gateway's startup hook (refreshBuiltinSets)
// called SetBuiltinSets — so every app detail showed
// "清单未下载" even though the lists were downloaded and fresh.
// These tests pin the Bot-side startup load
// (loadBuiltinSetsFromCache, called by runBotContext) with no
// gateway hook involved and no network touched.

// seedFix14Cache writes minimal valid domestic sets plus two app
// community lists into dir: app-anthropic (3 domains) for claude,
// app-facebook (2) + app-instagram (2) + app-whatsapp (1) = 5 for
// meta.
func seedFix14Cache(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"cn-domain.list":         "example.cn\n",
		"geoip_cn.list":          "10.0.0.0/8\n",
		"app-anthropic.list":     "+.anthropic.com\n+.claude.ai\nclaudeusercontent.com\n",
		"app-facebook.list":      "+.facebook.com\n+.fbcdn.net\n",
		"app-instagram.list":     "+.instagram.com\n+.cdninstagram.com\n",
		"app-whatsapp.list":      "+.whatsapp.com\n",
		"app-openai.list":        "+.openai.com\n+.chatgpt.com\noaistatic.com\n",
		"app-google-gemini.list": "+.gemini.google.com\n+.generativelanguage.googleapis.com\n",
		"app-xai.list":           "+.x.ai\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// fix14Manager builds a Manager the way runBotContext receives
// it (manage.Open over a saved config), with claude and meta set
// to DIRECT. No gateway startup hook runs.
func fix14Manager(t *testing.T, dir string) *manage.Manager {
	t.Helper()
	cfg := config.Default()
	cfg.Bot.Token = "123456:ABC-def"
	cfg.Bot.Admins = []int64{111}
	cfg.Apps = map[string]string{"claude": "DIRECT", "meta": "DIRECT"}
	cfgPath := filepath.Join(dir, "conf", "5gpn-go.json")
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	paths := manage.Paths{
		Config:   cfgPath,
		ExitsDir: filepath.Join(dir, "exits"),
		Legacy: migrate.Paths{
			ConfDir:      filepath.Join(dir, "conf"),
			ExitsDir:     filepath.Join(dir, "exits"),
			Rules:        filepath.Join(dir, "rules.conf"),
			WireGuardDir: filepath.Join(dir, "wg"),
		},
	}
	m, err := manage.Open(paths)
	if err != nil {
		t.Fatalf("manage.Open: %v", err)
	}
	return m
}

func fix14ListDomains(t *testing.T, m *manage.Manager) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, st := range m.Apps() {
		out[st.Key] = st.ListDomains
	}
	return out
}

func TestLoadBuiltinSetsFromCache(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "rulesets")
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	seedFix14Cache(t, cacheDir)

	m := fix14Manager(t, dir)
	// Before the load the engine has no sets at all. (Checked
	// through the engine directly: Apps() itself refreshes from
	// the cache, so it cannot observe the pre-load state.)
	if n := m.Engine().DomainSetLen("app-anthropic"); n != 0 {
		t.Fatalf("app-anthropic size before load = %d, want 0", n)
	}
	loaded := loadBuiltinSetsFromCache(m, m.Snapshot())
	if !loaded.Ready() {
		t.Fatal("load from a complete fake cache must be Ready")
	}
	if got := fix14ListDomains(t, m); got["claude"] != 3 {
		t.Fatalf("claude ListDomains = %d, want 3", got["claude"])
	} else if got["meta"] != 5 {
		t.Fatalf("meta ListDomains = %d, want 5", got["meta"])
	}
}

func TestRunBotContextLoadsCachedRuleSets(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "rulesets")
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	seedFix14Cache(t, cacheDir)
	// The Bot state files must stay inside the temp dir, and the
	// poll loop must exit as soon as it starts.
	t.Setenv("TG_STATE_FILE", filepath.Join(dir, "tgbot-state.json"))
	t.Setenv("PGW_GO_OFFSET", filepath.Join(dir, "tgbot-go.offset"))

	m := fix14Manager(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled: runBotContext sets up, then the poll loop exits at once
	err := runBotContext(ctx, m)
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("runBotContext with a cancelled context = %v, want context.Canceled", err)
	}
	// The Bot startup load ran before the poll loop: the engine
	// now knows the app lists, with no gateway hook involved.
	// (Checked through the engine directly: Apps() refreshes
	// from the cache on its own, so only the engine state pins
	// that the startup load itself ran.)
	if n := m.Engine().DomainSetLen("app-anthropic"); n != 3 {
		t.Fatalf("app-anthropic size after runBotContext = %d, want 3", n)
	}
	if got := fix14ListDomains(t, m); got["claude"] != 3 {
		t.Fatalf("claude ListDomains after runBotContext = %d, want 3", got["claude"])
	} else if got["meta"] != 5 {
		t.Fatalf("meta ListDomains after runBotContext = %d, want 5", got["meta"])
	}
	if !m.Engine().DomesticRulesReady() {
		t.Fatal("domestic rules must be ready after the Bot startup load")
	}
}
