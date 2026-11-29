package manage

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/policy"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// fix13: the Manager-level agreement between the DoT path and the
// takeover path, plus the status counters. The engine-level
// agreement lives in internal/policy/agreement_test.go; this file
// pins that the MANAGER's engine (the one the gateway and DoT
// actually decide through) agrees too, that a gateway reload picks
// the new split up, and that the counters report the loaded policy.

// TestFix13ManagerDoTTakeoverAgreement: for every decision class,
// Manager.Decision (takeover Match), Manager.DecisionContext
// (takeover MatchContext), Engine.ShortCircuit and Engine.Decide
// (DoT) agree on action, egress and rule — and DoT's RealIP
// follows the class (only an explicit direct hit answers the real
// IP; proxy:DIRECT and FINAL synthesise).
func TestFix13ManagerDoTTakeoverAgreement(t *testing.T) {
	ctx := context.Background()
	cacheDir := filepath.Join(t.TempDir(), "rulesets")
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	seedBuiltinCache(t, cacheDir, "baidu.com\n", "58.32.0.0/11\n")
	gw, bot, dir := newFix12Managers(t)

	// Domestic sets are not ready until the cache is loaded.
	if gw.Engine().DomesticRulesReady() {
		t.Fatal("DomesticRulesReady before loading the sets, want false")
	}
	gw.SetBuiltinSets(ruleset.LoadBuiltinSetsCached(ruleset.NewFetcher(cacheDir)).Sets)
	if !gw.Engine().DomesticRulesReady() {
		t.Fatal("DomesticRulesReady after loading the sets, want true")
	}

	// The Bot sets the AI apps to DIRECT (the user's 02:28 state)
	// and adds two custom rules; the gateway picks both up on
	// reload. No network is touched: SetApp's pre-fetch is nil
	// in tests, and the sets come from the seeded cache.
	for _, app := range []string{"chatgpt", "claude"} {
		if err := bot.SetApp(ctx, app, "DIRECT"); err != nil {
			t.Fatalf("bot SetApp(%s): %v", app, err)
		}
	}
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
	gw.SetRulesStore(newStore())
	botStore := newStore()
	bot.SetRulesStore(botStore)
	if err := botStore.SetRules([]string{
		"DOMAIN-SUFFIX,claude.ai,block",
		"DOMAIN-SUFFIX,shadow.example,direct",
	}); err != nil {
		t.Fatalf("bot SetRules: %v", err)
	}
	if err := gw.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	type want struct {
		action string
		egress string
		realIP bool
		rule   string
	}
	cases := []struct {
		name    string
		domain  string
		resolve bool // needs resolved IPs (no pure-domain hit)
		addrs   []netip.Addr
		want    want
	}{
		// App split: chatgpt -> DIRECT is proxy:DIRECT.
		{"app-direct", "chatgpt.com", false, nil, want{"proxy", "DIRECT", false, "DOMAIN-SUFFIX,chatgpt.com,proxy:DIRECT"}},
		// Custom rule beats the app split.
		{"custom-beats-app", "claude.ai", false, nil, want{"REJECT", "", false, "DOMAIN-SUFFIX,claude.ai,block"}},
		// Custom direct rule: the real IP is answered.
		{"custom-direct", "shadow.example", false, nil, want{"DIRECT", "", true, "DOMAIN-SUFFIX,shadow.example,direct"}},
		// Domestic set: direct with the real IP.
		{"domestic", "baidu.com", false, nil, want{"DIRECT", "", true, "RULE-SET,cn-domain,direct"}},
		// GoogleFix beats everything after the app rules:
		// dl.google.com goes proxy even though it is a
		// domestic-listed domain in other fixtures.
		{"googlefix", "dl.google.com", false, nil, want{"WTT", "WTT", false, "DOMAIN-SUFFIX,dl.google.com,proxy"}},
		// Unmatched foreign: FINAL (proxy:WTT).
		{"unmatched-final", "discord.com", true, []netip.Addr{netip.MustParseAddr("162.159.135.232")}, want{"WTT", "WTT", false, "FINAL"}},
		// GEOIP: a foreign-looking domain resolving to a CN
		// address is direct.
		{"geoip-cn", "leak.example", true, []netip.Addr{netip.MustParseAddr("58.60.9.47")}, want{"DIRECT", "", true, "GEOIP,CN,direct"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.resolve {
				// Takeover paths (pure domain).
				m := gw.Decision("", tc.domain)
				if m.Action != tc.want.action || m.Egress != tc.want.egress || m.Rule != tc.want.rule {
					t.Fatalf("Decision(%q) = %+v, want action=%q egress=%q rule=%q", tc.domain, m, tc.want.action, tc.want.egress, tc.want.rule)
				}
				rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
				defer cancel()
				mc := gw.DecisionContext(rctx, "", tc.domain)
				if mc.Action != tc.want.action || mc.Egress != tc.want.egress || mc.Rule != tc.want.rule {
					t.Fatalf("DecisionContext(%q) = %+v, want action=%q egress=%q rule=%q", tc.domain, mc, tc.want.action, tc.want.egress, tc.want.rule)
				}
				// DoT paths (short-circuit, no DNS involved).
				dd, ok := gw.Engine().ShortCircuit(tc.domain, 443)
				if !ok {
					t.Fatalf("ShortCircuit(%q) missed, want a pure-domain hit", tc.domain)
				}
				if dd.Action != tc.want.action || dd.Egress != tc.want.egress || dd.Rule != tc.want.rule || dd.RealIP() != tc.want.realIP {
					t.Fatalf("ShortCircuit(%q) = %+v realIP=%v, want action=%q egress=%q rule=%q realIP=%v", tc.domain, dd, dd.RealIP(), tc.want.action, tc.want.egress, tc.want.rule, tc.want.realIP)
				}
				dfull := gw.Engine().Decide(ctx, tc.domain, 443)
				if dfull.Action != tc.want.action || dfull.Egress != tc.want.egress || dfull.RealIP() != tc.want.realIP {
					t.Fatalf("Decide(%q) = %+v realIP=%v, want action=%q egress=%q realIP=%v", tc.domain, dfull, dfull.RealIP(), tc.want.action, tc.want.egress, tc.want.realIP)
				}
				return
			}
			// Resolved paths (the caller supplies the
			// addresses, as DoT does with its real upstream
			// answer): MatchResolved vs DecideResolved. The
			// pure-domain paths cannot see GEOIP/FINAL here —
			// they decide without addresses — so they are
			// not asserted for these cases.
			mr := gw.Engine().MatchResolved(policy.TargetFromHostPort(tc.domain, 443), tc.addrs)
			if mr.Action != tc.want.action || mr.Egress != tc.want.egress || mr.Rule != tc.want.rule {
				t.Fatalf("MatchResolved(%q) = %+v, want action=%q egress=%q rule=%q", tc.domain, mr, tc.want.action, tc.want.egress, tc.want.rule)
			}
			dr := gw.Engine().DecideResolved(tc.domain, 443, tc.addrs)
			if dr.Action != tc.want.action || dr.Egress != tc.want.egress || dr.Rule != tc.want.rule || dr.RealIP() != tc.want.realIP {
				t.Fatalf("DecideResolved(%q) = %+v realIP=%v, want action=%q egress=%q rule=%q realIP=%v", tc.domain, dr, dr.RealIP(), tc.want.action, tc.want.egress, tc.want.rule, tc.want.realIP)
			}
		})
	}
}

// TestFix13CountersMatchLoadedPolicy pins the status counters to
// the loaded policy: the apps count is the apps set in the config,
// and the rules count is the effective rule lines (defaults +
// file) from the store — not the dead len(cfg.Rules).
func TestFix13CountersMatchLoadedPolicy(t *testing.T) {
	ctx := context.Background()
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
	botStore := newStore()
	bot.SetRulesStore(botStore)
	gw.SetRulesStore(newStore())

	base, err := botStore.RuleLines()
	if err != nil {
		t.Fatalf("RuleLines: %v", err)
	}
	// Baseline is the built-in defaults only (the Speedtest line).
	if len(base) != 1 || !strings.Contains(base[0], "speedtest-domain-set.yaml") {
		t.Fatalf("baseline RuleLines = %v, want only the Speedtest default", base)
	}

	for _, app := range []string{"chatgpt", "claude", "gemini", "grok", "meta"} {
		if err := bot.SetApp(ctx, app, "DIRECT"); err != nil {
			t.Fatalf("bot SetApp(%s): %v", app, err)
		}
	}
	custom := []string{
		"DOMAIN-SUFFIX,example.org,direct",
		"DOMAIN-SUFFIX,blocked.example,block",
	}
	if err := botStore.SetRules(custom); err != nil {
		t.Fatalf("SetRules: %v", err)
	}
	// One reload picks up both the apps and the rules (the
	// store must have rules before the gateway reloads — a
	// reload with an attached but empty store refuses).
	if err := gw.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if n := len(gw.Snapshot().Apps); n != 5 {
		t.Fatalf("apps = %d, want 5", n)
	}

	lines, err := botStore.RuleLines()
	if err != nil {
		t.Fatalf("RuleLines: %v", err)
	}
	if len(lines) != len(base)+len(custom) {
		t.Fatalf("RuleLines = %d, want %d (baseline + custom)", len(lines), len(base)+len(custom))
	}
	for _, want := range custom {
		found := false
		for _, l := range lines {
			if l == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("RuleLines %v missing %q", lines, want)
		}
	}
	if probs, err := gw.RuleProblems(); err != nil || len(probs) != 0 {
		t.Fatalf("RuleProblems = %v, err = %v, want none for valid rules", probs, err)
	}

	// Deleting a rule shrinks the count by exactly one.
	if err := botStore.SetRules(custom[:1]); err != nil {
		t.Fatalf("SetRules (delete): %v", err)
	}
	lines, err = botStore.RuleLines()
	if err != nil {
		t.Fatalf("RuleLines: %v", err)
	}
	if len(lines) != len(base)+1 {
		t.Fatalf("RuleLines after delete = %d, want %d", len(lines), len(base)+1)
	}

	// An invalid line is rejected as a whole write and leaves
	// the rest intact (first bad line named in the error).
	if err := botStore.SetRules([]string{"DOMAIN-SUFFIX,example.org,direct", "BOGUS,,"}); err == nil || !strings.Contains(err.Error(), "BOGUS") {
		t.Fatalf("SetRules invalid line err = %v, want it to name BOGUS", err)
	}
	lines, err = botStore.RuleLines()
	if err != nil {
		t.Fatalf("RuleLines: %v", err)
	}
	if len(lines) != len(base)+1 {
		t.Fatalf("RuleLines after rejected write = %d, want %d (rest intact)", len(lines), len(base)+1)
	}
}
