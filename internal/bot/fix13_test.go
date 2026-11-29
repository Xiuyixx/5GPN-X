package bot

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
)

// fix13: the split/routing Bot UI rewritten per 5gpn-next. The
// policy map is gone; the rules page shows the match order, flags
// per-rule problems and legacy category lines, the app detail comes
// from the Manager split state, and AddRule explains the effect of
// the rule it just added.

func TestFix13ShowRulesOrderNoteProblemsAndLegacy(t *testing.T) {
	ops, _, _, store := testLiveOps(t)
	ctx := context.Background()
	// Only "us" is a known exit here: "OldCategory" is a legacy
	// category action (a problem, and a legacy line).
	store.ExitExists = func(name string) bool { return name == "us" }
	if err := os.WriteFile(store.RulesPath, []byte(
		"DOMAIN-SUFFIX,google.com,us\n"+
			"DOMAIN-SUFFIX,bad..com,direct\n"+
			"DOMAIN-SUFFIX,legacy.com,OldCategory\n"+
			"FINAL,us\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := ops.ShowRules(ctx)
	for _, want := range []string{
		"自定义规则 → 应用分流 → 国内直连 → 默认出口，命中即停",
		"1. DOMAIN-SUFFIX,google.com,us",
		"⚠️ 不生效",
		"旧分类写法",
		"legacy.com,OldCategory",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("ShowRules missing %q:\n%s", want, got)
		}
	}
	// The problems op keys are 1-based file line numbers.
	problems, err := ops.RuleProblems(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != 2 || problems[2] == "" || problems[3] == "" {
		t.Fatalf("RuleProblems = %v, want problems on lines 2 and 3", problems)
	}
	if _, bad := problems[1]; bad {
		t.Fatalf("RuleProblems flags the good line 1: %v", problems)
	}
	legacy := ops.LegacyRuleLines(ctx)
	if len(legacy) != 1 || !strings.Contains(legacy[0], "legacy.com") {
		t.Fatalf("LegacyRuleLines = %v, want the legacy.com line", legacy)
	}
}

func TestFix13ShowRulesFirstTen(t *testing.T) {
	ops, _, _, store := testLiveOps(t)
	ctx := context.Background()
	var lines []string
	for i := 0; i < 12; i++ {
		lines = append(lines, "DOMAIN-SUFFIX,site"+strings.Repeat("a", i+1)+".com,direct")
	}
	if err := os.WriteFile(store.RulesPath, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := ops.ShowRules(ctx)
	if !strings.Contains(got, "… 另有 2 条") {
		t.Fatalf("ShowRules missing the overflow line:\n%s", got)
	}
	if strings.Contains(got, "siteaaaaaaaaaaaa.com") {
		t.Fatalf("ShowRules shows rule 12 past the first 10:\n%s", got)
	}
}

func TestFix13AddRuleExplainsEffect(t *testing.T) {
	ops, _, reloads := newFix12LiveOps(t, t.TempDir())
	ctx := context.Background()
	// A direct rule: the phone connects itself.
	got := ops.AddRule(ctx, "DOMAIN-SUFFIX,added.com,direct")
	if !strings.Contains(got, "分流规则已更新") {
		t.Fatalf("AddRule = %q", got)
	}
	for _, want := range []string{"命中示例：<code>added.com</code>", "DOMAIN-SUFFIX,added.com,direct", "由手机直连"} {
		if !strings.Contains(got, want) {
			t.Fatalf("AddRule missing effect %q:\n%s", want, got)
		}
	}
	// A proxy:DIRECT rule: through the gateway, out direct — the
	// site sees the server IP. This is the fix13 app→DIRECT
	// meaning, shown for rules too.
	got = ops.AddRule(ctx, "DOMAIN-SUFFIX,via-gw.com,proxy:DIRECT")
	if !strings.Contains(got, "分流规则已更新") {
		t.Fatalf("AddRule proxy:DIRECT = %q", got)
	}
	if !strings.Contains(got, "经网关、由网关本机直出，网站看到服务器 IP") {
		t.Fatalf("AddRule proxy:DIRECT missing the gateway meaning:\n%s", got)
	}
	// A bad rule is still rejected with the reason (the store
	// names the available exits); no effect line is invented.
	got = ops.AddRule(ctx, "DOMAIN-SUFFIX,bad.com,no-such-exit")
	if strings.Contains(got, "命中示例") || !strings.Contains(got, "失败") {
		t.Fatalf("AddRule bad exit = %q", got)
	}
	if *reloads != 2 {
		t.Fatalf("ReloadGateway called %d times, want 2 (one per successful add)", *reloads)
	}
}

// newFix13LiveOps builds LiveOps over a Manager the test holds on
// to, so the test can SetApp directly and then read it back
// through the Bot ops.
func newFix13LiveOps(t *testing.T, dir string) (*Ops, *manage.Manager, *rules.Store) {
	t.Helper()
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "WTT", Type: "socks5"})
	m := manage.New(cfg, "")
	store := rules.NewStore()
	store.RulesPath = filepath.Join(dir, "rules.conf")
	store.DefaultPath = ""
	store.LockFile = filepath.Join(dir, "routing.lock")
	// Same RULE-SET cache redirect as newFix12LiveOps: a fetch that
	// writes to the cache must land in the temp dir, not
	// /etc/5gpn/rulesets (non-root CI cannot create it).
	store.RulesetCache = filepath.Join(dir, "rulesets")
	// The builtin remote RULE-SET in DefaultRulesText must resolve
	// offline, or every SetRules/AddRuleSet fails on the fetch.
	store.Client = fakeRulesetClient()
	ops := NewLiveOps(LiveOpsOptions{
		Manager:       m,
		Rules:         store,
		ReloadGateway: func(ctx context.Context) error { return nil },
	})
	return ops, m, store
}

func TestFix13AppsAndCheckApp(t *testing.T) {
	ops, m, _ := newFix13LiveOps(t, t.TempDir())
	ctx := context.Background()
	apps := ops.Apps(ctx)
	if len(apps) != 14 {
		t.Fatalf("Apps = %d entries, want the 14-app catalog", len(apps))
	}
	choices := ops.AppEgressChoices(ctx)
	if len(choices) == 0 || choices[0][0] != "DIRECT" || choices[0][1] != "本机直出" {
		t.Fatalf("AppEgressChoices = %v, want DIRECT first", choices)
	}
	// The five AI apps keep their DIRECT setting: set Claude to
	// DIRECT and check it routes that way.
	if err := m.SetApp(ctx, "claude", "DIRECT"); err != nil {
		t.Fatalf("SetApp claude DIRECT: %v", err)
	}
	st, ok := ops.App(ctx, "claude")
	if !ok || st.Egress != "DIRECT" || st.EgressDisplay != "本机直出" || st.Core != 4 {
		t.Fatalf("App(claude) = %+v ok=%v, want DIRECT/本机直出/Core 4", st, ok)
	}
	// With no list downloaded yet the status says so (ListDomains 0).
	if st.ListDomains != 0 {
		t.Fatalf("App(claude) ListDomains = %d, want 0 before any list download", st.ListDomains)
	}
	res, err := ops.CheckApp(ctx, "claude")
	if err != nil {
		t.Fatalf("CheckApp: %v", err)
	}
	if len(res.Mismatches) != 0 {
		t.Fatalf("CheckApp mismatches = %+v, want none while the app routes DIRECT", res.Mismatches)
	}
	// A custom rule above the app rules steals a Core domain; the
	// check must name it.
	if msg := ops.SetRules(ctx, "DOMAIN-SUFFIX,claude.ai,block"); strings.Contains(msg, "失败") {
		t.Fatalf("SetRules failed: %s", msg)
	}
	res, err = ops.CheckApp(ctx, "claude")
	if err != nil {
		t.Fatalf("CheckApp after stealing rule: %v", err)
	}
	if len(res.Mismatches) != 1 || res.Mismatches[0].Domain != "claude.ai" || res.Mismatches[0].Action != "REJECT" {
		t.Fatalf("CheckApp mismatches = %+v, want the claude.ai block (engine action REJECT)", res.Mismatches)
	}
	if !strings.Contains(res.Mismatches[0].Rule, "claude.ai") {
		t.Fatalf("CheckApp mismatch names no stealing rule: %+v", res.Mismatches[0])
	}
	// An app following the default cannot be checked.
	if _, err := ops.CheckApp(ctx, "chatgpt"); err == nil {
		t.Fatal("CheckApp on a follow-default app must fail")
	}
}
