package manage

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
)

// fix12: the 02:29 AI-app split bug. The user set ChatGPT, Claude,
// Gemini, Grok and Meta to DIRECT in the Bot, but the gateway kept
// routing them to the proxy default (HKBN-WTT): the Bot's SetApp
// persisted cfg.Apps into 5gpn-go.json, yet the gateway never
// re-read them — the appset handler never signalled a reload, and
// reloadLocked() never re-read cfg.Apps even on SIGHUP. These
// tests simulate the two processes (a Bot manager and a gateway
// manager sharing one config file) and prove the whole chain.

// newFix12Managers opens two Managers on one shared config file:
// gw is the gateway process, bot is the Bot process. FINAL is a
// proxy exit (WTT), so an app the gateway does not know about
// routes to proxy — the visible symptom before the fix.
func newFix12Managers(t *testing.T) (gw, bot *Manager, dir string) {
	t.Helper()
	dir = t.TempDir()
	paths := Paths{
		Config:   filepath.Join(dir, "conf", "5gpn-go.json"),
		ExitsDir: filepath.Join(dir, "exits"),
		Legacy: migrate.Paths{
			ConfDir:      filepath.Join(dir, "conf"),
			ExitsDir:     filepath.Join(dir, "exits"),
			Rules:        filepath.Join(dir, "rules.conf"),
			WireGuardDir: filepath.Join(dir, "wg"),
		},
	}
	cfg := config.Default()
	cfg.Egress = []config.EgressConfig{{Name: "WTT", Type: "shadowsocks"}}
	cfg.Final = "proxy:WTT"
	cfg.DefaultExit = "WTT"
	if err := cfg.Save(paths.Config); err != nil {
		t.Fatal(err)
	}
	var err error
	if gw, err = Open(paths); err != nil {
		t.Fatal(err)
	}
	if bot, err = Open(paths); err != nil {
		t.Fatal(err)
	}
	return gw, bot, dir
}

func TestFix12ReloadPicksUpAppTargets(t *testing.T) {
	ctx := context.Background()
	gw, bot, _ := newFix12Managers(t)

	// Baseline: with no app set, the AI domains follow FINAL.
	if d := gw.Decision("", "claude.ai"); !d.IsProxy() {
		t.Fatalf("baseline claude.ai: action %q, want proxy (FINAL)", d.Action)
	}
	if d := gw.Decision("", "discord.com"); !d.IsProxy() {
		t.Fatalf("baseline discord.com: action %q, want proxy (FINAL)", d.Action)
	}

	// The Bot process sets the five AI apps to DIRECT, exactly as
	// the user did in the Bot at 02:28. This writes the shared
	// config file; the gateway process must not see it yet.
	for _, app := range []string{"chatgpt", "claude", "gemini", "grok", "meta"} {
		if err := bot.SetApp(ctx, app, "DIRECT"); err != nil {
			t.Fatalf("bot SetApp(%s): %v", app, err)
		}
	}
	if got := bot.Snapshot().Apps["claude"]; got != "DIRECT" {
		t.Fatalf("bot config claude = %q, want DIRECT", got)
	}
	// The file has it, but the gateway's live engine is still
	// stale — this is the bug as the user saw it (DoT logged
	// claude.ai -> proxy).
	if d := gw.Decision("", "claude.ai"); !d.IsProxy() {
		t.Fatalf("pre-reload claude.ai: action %q, want proxy (stale engine)", d.Action)
	}

	// The SIGHUP reload (what fix12's Bot now triggers) must pick
	// the app targets up.
	if err := gw.Reload(); err != nil {
		t.Fatalf("gateway Reload: %v", err)
	}

	// The AI apps now route via the gateway to a direct dial,
	// through both the takeover path and the DoT path (fix13:
	// app -> DIRECT is proxy:DIRECT, not a bare DIRECT rule --
	// DoT synthesises the gateway IP and the gateway dials
	// direct, so the site sees the server IP).
	aiDomains := map[string]string{
		"chatgpt.com": "chatgpt", "openai.com": "chatgpt",
		"claude.ai": "claude", "anthropic.com": "claude",
		"gemini.google.com": "gemini", "grok.com": "grok",
		"x.ai": "grok", "facebook.com": "meta",
		"instagram.com": "meta",
	}
	for domain := range aiDomains {
		if d := gw.Decision("", domain); !d.IsProxy() || d.Egress != "DIRECT" {
			t.Errorf("takeover %s: action %q egress %q rule %q, want proxy:DIRECT", domain, d.Action, d.Egress, d.Rule)
		}
		if d := gw.DecisionContext(ctx, "", domain); !d.IsProxy() || d.Egress != "DIRECT" {
			t.Errorf("takeover-context %s: action %q egress %q rule %q, want proxy:DIRECT", domain, d.Action, d.Egress, d.Rule)
		}
		if d, ok := gw.Engine().ShortCircuit(domain, 443); !ok || d.Action != "proxy" || d.Egress != "DIRECT" || d.RealIP() {
			t.Errorf("DoT short-circuit %s: action %q egress %q ok=%v realIP=%v, want proxy:DIRECT (synthesised)", domain, d.Action, d.Egress, ok, d.RealIP())
		}
		if d := gw.Engine().Decide(ctx, domain, 443); d.Action != "proxy" || d.Egress != "DIRECT" || d.RealIP() {
			t.Errorf("DoT decide %s: action %q egress %q realIP=%v, want proxy:DIRECT (synthesised)", domain, d.Action, d.Egress, d.RealIP())
		}
	}
	// The default still proxies other international domains.
	if d := gw.Decision("", "discord.com"); !d.IsProxy() {
		t.Errorf("discord.com: action %q, want proxy (default)", d.Action)
	}
	if d := gw.Decision("", "medium.com"); !d.IsProxy() {
		t.Errorf("medium.com: action %q, want proxy (default)", d.Action)
	}
	// And the status counters now agree with the loaded policy:
	// 5 apps set, 0 custom rules.
	if n := len(gw.Snapshot().Apps); n != 5 {
		t.Errorf("apps = %d, want 5", n)
	}
}

// TestFix12ReloadAppTargetsNoStore proves the app-target pickup
// does not depend on a rules store: with no store attached the
// engine is invalidated and rebuilds lazily from the fresh Apps.
func TestFix12ReloadAppTargetsNoStore(t *testing.T) {
	ctx := context.Background()
	gw, bot, _ := newFix12Managers(t)
	if err := bot.SetApp(ctx, "claude", "DIRECT"); err != nil {
		t.Fatal(err)
	}
	if err := gw.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if d := gw.Decision("", "claude.ai"); !d.IsProxy() || d.Egress != "DIRECT" {
		t.Fatalf("claude.ai: action %q egress %q rule %q, want proxy:DIRECT", d.Action, d.Egress, d.Rule)
	}
}

// TestFix12CustomRulePickedUpOnReload proves the custom-rules
// side of the same chain: a rule written to the rules file by
// another process (the Bot) is picked up by the gateway's reload
// (CompileTable re-reads the file). The Bot-side trigger for this
// is covered by the bot package tests.
func TestFix12CustomRulePickedUpOnReload(t *testing.T) {
	gw, bot, dir := newFix12Managers(t)
	newStore := func() *rules.Store {
		s := rules.NewStore()
		s.RulesPath = filepath.Join(dir, "rules.conf")
		s.DefaultPath = ""
		s.LockFile = filepath.Join(dir, "routing.lock")
		s.CurrentExit = ""
		// The builtin remote RULE-SET in DefaultRulesText must
		// resolve offline, or SetRules fails on the fetch.
		s.Client = fakeRulesetClient()
		return s
	}
	// One store per process, both on the same files.
	gw.SetRulesStore(newStore())
	botStore := newStore()
	bot.SetRulesStore(botStore)
	if err := botStore.SetRules([]string{"DOMAIN-SUFFIX,example.org,direct"}); err != nil {
		t.Fatalf("bot SetRules: %v", err)
	}
	// The Bot process wrote the file; the gateway has not reloaded
	// yet, so its table still predates the rule.
	if d := gw.Decision("", "example.org"); !d.IsProxy() {
		t.Fatalf("pre-reload example.org: action %q, want proxy", d.Action)
	}
	if err := gw.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if d := gw.Decision("", "example.org"); !d.IsDirect() {
		t.Fatalf("post-reload example.org: action %q rule %q, want direct", d.Action, d.Rule)
	}
	// DoT and takeover agree on the custom rule too.
	if d, ok := gw.Engine().ShortCircuit("example.org", 443); !ok || !strings.EqualFold(d.Action, "direct") {
		t.Fatalf("DoT example.org: action %q ok=%v, want direct", d.Action, ok)
	}
}
