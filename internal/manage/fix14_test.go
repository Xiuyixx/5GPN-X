package manage

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// fix14: the Bot always showed "清单未下载" on every app detail
// page, even though the lists were downloaded and fresh. Root
// cause: the Bot process never loaded the cached builtin rule
// sets into its engine — only the gateway's startup hook called
// SetBuiltinSets. These tests pin the two halves of the fix:
// (1) a Bot-process-style Manager (built the way runBotContext
// builds it, with NO gateway startup hook) reports the real list
// counts once the cache is loaded, and (2) Apps() picks cache
// changes up on the next render, so a list downloaded later
// (gateway refresher, SetApp pre-fetch) shows up without a
// restart. No network is touched: all lists come from a seeded
// fake cache dir (PGW_RULESET_CACHE).

// seedAppList writes one app community list into the fake cache.
func seedAppList(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name+".list"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFix14AppsShowsCachedListCounts(t *testing.T) {
	ctx := context.Background()
	cacheDir := filepath.Join(t.TempDir(), "rulesets")
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	seedBuiltinCache(t, cacheDir, "example.cn\n", "10.0.0.0/8\n")
	// claude -> app-anthropic (3 domains); meta -> app-facebook
	// (2) + app-instagram (2) + app-whatsapp (1) = 5.
	seedAppList(t, cacheDir, "app-anthropic", "+.anthropic.com\n+.claude.ai\nclaudeusercontent.com\n")
	seedAppList(t, cacheDir, "app-facebook", "+.facebook.com\n+.fbcdn.net\n")
	seedAppList(t, cacheDir, "app-instagram", "+.instagram.com\n+.cdninstagram.com\n")
	seedAppList(t, cacheDir, "app-whatsapp", "+.whatsapp.com\n")

	m, _ := newTestManager(t)
	for _, app := range []string{"claude", "meta"} {
		if err := m.SetApp(ctx, app, "DIRECT"); err != nil {
			t.Fatalf("SetApp %s: %v", app, err)
		}
	}
	// The Bot startup load (cmd/5gpn-go loadBuiltinSetsFromCache):
	// cache-only, no gateway hook involved.
	m.SetBuiltinSets(ruleset.LoadBuiltinSetsCachedFrom(
		ruleset.NewFetcher(cacheDir),
		ruleset.DefaultBuiltinSetsFor(m.Snapshot().Apps)).Sets)

	apps := m.Apps()
	byKey := map[string]AppStatus{}
	for _, st := range apps {
		byKey[st.Key] = st
	}
	if st := byKey["claude"]; st.ListDomains != 3 {
		t.Fatalf("claude ListDomains = %d, want 3", st.ListDomains)
	} else if st.Core != 4 {
		t.Fatalf("claude Core = %d, want 4", st.Core)
	}
	if st := byKey["meta"]; st.ListDomains != 5 {
		t.Fatalf("meta ListDomains = %d, want 5", st.ListDomains)
	} else if st.Core != 9 {
		t.Fatalf("meta Core = %d, want 9", st.Core)
	}
	if n := m.Engine().DomainSetLen("app-anthropic"); n != 3 {
		t.Fatalf("engine app-anthropic size = %d, want 3", n)
	}
}

func TestFix14AppsPicksUpCacheChanges(t *testing.T) {
	ctx := context.Background()
	cacheDir := filepath.Join(t.TempDir(), "rulesets")
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	// Domestic sets are present from the start (the refresh only
	// replaces sets when the load is Ready); the app list arrives
	// later, the way the gateway's refresher delivers it.
	seedBuiltinCache(t, cacheDir, "example.cn\n", "10.0.0.0/8\n")

	m, _ := newTestManager(t)
	if err := m.SetApp(ctx, "claude", "DIRECT"); err != nil {
		t.Fatalf("SetApp claude: %v", err)
	}
	listDomains := func() int {
		for _, st := range m.Apps() {
			if st.Key == "claude" {
				return st.ListDomains
			}
		}
		t.Fatal("claude missing from Apps()")
		return -1
	}
	if got := listDomains(); got != 0 {
		t.Fatalf("ListDomains before the list arrives = %d, want 0", got)
	}
	// The list lands in the cache: the next render picks it up
	// with no reload and no restart.
	seedAppList(t, cacheDir, "app-anthropic", "+.anthropic.com\n+.claude.ai\nclaudeusercontent.com\n")
	if got := listDomains(); got != 3 {
		t.Fatalf("ListDomains after the list arrives = %d, want 3", got)
	}
	// The list changes upstream: a rewrite with a bumped mtime
	// is picked up too.
	path := filepath.Join(cacheDir, "app-anthropic.list")
	if err := os.WriteFile(path, []byte("+.anthropic.com\n+.claude.ai\nclaudeusercontent.com\n+.ant.dev\n+.anthropic.team\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	if got := listDomains(); got != 5 {
		t.Fatalf("ListDomains after the list changes = %d, want 5", got)
	}
	// The Core domains still apply throughout: the app routes
	// proxy:DIRECT with or without its list.
	if d := m.Decision("claude", "claude.ai"); d.Action != "proxy" || d.Egress != "DIRECT" {
		t.Fatalf("claude.ai decision: %#v, want proxy:DIRECT", d)
	}
}

func TestFix14AppsEmptyCacheShowsWarning(t *testing.T) {
	ctx := context.Background()
	cacheDir := filepath.Join(t.TempDir(), "rulesets")
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}

	m, _ := newTestManager(t)
	if err := m.SetApp(ctx, "claude", "DIRECT"); err != nil {
		t.Fatalf("SetApp claude: %v", err)
	}
	for _, st := range m.Apps() {
		if st.Key == "claude" {
			if st.ListDomains != 0 {
				t.Fatalf("claude ListDomains = %d with an empty cache, want 0", st.ListDomains)
			}
			if st.Core != 4 {
				t.Fatalf("claude Core = %d, want 4", st.Core)
			}
		}
	}
	// With no lists at all the engine still decides through the
	// Core domains; nothing panics and nothing fails closed.
	if d := m.Decision("claude", "claude.ai"); d.Action != "proxy" || d.Egress != "DIRECT" {
		t.Fatalf("claude.ai decision with empty cache: %#v, want proxy:DIRECT", d)
	}
}
