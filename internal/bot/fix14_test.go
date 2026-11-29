package bot

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// fix14: the app detail always showed "清单未下载" because the
// Bot process never loaded the cached rule sets. These tests pin
// the rendering through the real Manager (Ops left nil, so the
// handler falls back to Manager.Apps()): with the lists in the
// cache the detail shows the real counts; with an empty cache it
// shows the warning — with the new wording, not the old
// "重选一次出口即可重试" hint.

// fix14Handler builds a Handler whose Manager is the real one
// (no stubbed Ops), with chatgpt set to DIRECT. When cacheDir
// holds the lists, the sets are loaded the way the Bot startup
// does (cache-only); otherwise the engine stays empty.
func fix14Handler(t *testing.T, ts *httptest.Server, cacheDir string, withLists bool) *Handler {
	t.Helper()
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(cacheDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("cn-domain.list", "example.cn\n")
	write("geoip_cn.list", "10.0.0.0/8\n")
	if withLists {
		write("app-openai.list", "+.openai.com\n+.chatgpt.com\noaistatic.com\n")
	}
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "us", Type: "ss"})
	m := manage.New(cfg, "")
	if err := m.SetApp(context.Background(), "chatgpt", "DIRECT"); err != nil {
		t.Fatalf("SetApp chatgpt: %v", err)
	}
	m.SetBuiltinSets(ruleset.LoadBuiltinSetsCachedFrom(
		ruleset.NewFetcher(cacheDir),
		ruleset.DefaultBuiltinSetsFor(m.Snapshot().Apps)).Sets)
	h := &Handler{
		Client:  NewTelegramClient("test"),
		Manager: m,
		Admins:  map[int64]bool{1: true},
		Sync:    true,
	}
	h.Client.BaseURL = ts.URL
	return h
}

func TestFix14AppDetailShowsCachedListCounts(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := fix14Handler(t, ts, filepath.Join(t.TempDir(), "rulesets"), true)
	if err := h.Handle(context.Background(), cbUpdate(1, "app:chatgpt")); err != nil {
		t.Fatal(err)
	}
	// The body is JSON-encoded, so the <b> tags arrive as
	// \u003c escapes; match the raw escaped form. (The space
	// between 域名 and 清单 is a full-width space, as rendered.)
	if !f.contains(`域名　清单 \u003cb\u003e3\u003c/b\u003e 条 + 内置 6 条`) {
		t.Fatalf("app detail must show the cached list count: %v", f.bodies)
	}
	if f.contains("清单未下载") {
		t.Fatalf("app detail must not warn with the list cached: %v", f.bodies)
	}
}

func TestFix14AppDetailWarnsWhenListMissing(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := fix14Handler(t, ts, filepath.Join(t.TempDir(), "rulesets"), false)
	if err := h.Handle(context.Background(), cbUpdate(1, "app:chatgpt")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("清单未下载") {
		t.Fatalf("app detail must warn with no list cached: %v", f.bodies)
	}
	if !f.contains("下载后自动补齐") {
		t.Fatalf("app detail warning must use the new wording: %v", f.bodies)
	}
	if f.contains("重选一次出口") {
		t.Fatalf("app detail must not tell the user to re-select the exit: %v", f.bodies)
	}
}
