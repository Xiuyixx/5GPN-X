package manage

// M14 rule/decision wiring regressions (D21/D10/D16):
//
//   - D21: GEOSITE / RULE-SET rules must hit in Manager.Decision.
//     Before the fix, Decision parsed cfg.Rules with policy.New (no
//     resolver), so every set-backed rule silently never matched.
//   - D10: SetApp used to switch a named current exit to smart
//     first (lib/tgbot.py op_set_app), and Decision short-circuited
//     on the current-exit mode. Both are gone: the single engine
//     always runs, so SetApp just sets the override and Decision
//     never short-circuits on the default exit.
//   - D16: Store.ProxyDomain runs the wired DNSUpdater on success.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// fakeRoundTripper serves canned rule-set bodies by URL, so the
// compiled table can be built without network.
type fakeRoundTripper struct {
	bodies map[string][]byte
}

func (f fakeRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	body, ok := f.bodies[r.URL.String()]
	if !ok {
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("not found")), Header: make(http.Header), Request: r}, nil
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(body))), Header: make(http.Header), Request: r}, nil
}

// fakeRulesetClient returns an HTTP client that serves the builtin
// Speedtest rule set (the one remote RULE-SET in DefaultRulesText)
// and 404s everything else, so rule compilation never touches the
// network. Reuses the m14 fakeRoundTripper.
func fakeRulesetClient() *http.Client {
	return &http.Client{Transport: fakeRoundTripper{bodies: map[string][]byte{
		"https://clashios.app/static/rules/speedtest-domain-set.yaml": []byte("DOMAIN-SUFFIX,speedtest.net\n"),
	}}}
}

type d21Tree struct {
	dir   string
	mgr   *Manager
	store *rules.Store
}

func newD21Tree(t *testing.T, currentExit string) *d21Tree {
	t.Helper()
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "current-exit"), []byte(currentExit+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rulesPath := filepath.Join(dir, "rules.conf")
	if err := os.WriteFile(rulesPath, []byte("GEOSITE,telegram,Proxy\nDOMAIN-SUFFIX,example.com,direct\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy-map.conf")
	if err := os.WriteFile(policyPath, []byte("Proxy=direct\nSpeedtest=direct\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mgr, err := Open(Paths{
		Config:   filepath.Join(confDir, "5gpn-go.json"),
		ExitsDir: filepath.Join(dir, "exits"),
		Legacy: migrate.Paths{
			ConfDir:      confDir,
			ExitsDir:     filepath.Join(dir, "exits"),
			Rules:        rulesPath,
			WireGuardDir: filepath.Join(dir, "wg"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The telegram list is served as the MetaCubeX text .list
	// (fix13: GeositeURL returns the text URL, not the .mrs
	// binary). The Speedtest set is served the same way.
	store := &rules.Store{
		RulesPath:    rulesPath,
		DefaultPath:  "", // built-in defaults: the Speedtest RULE-SET line
		LockFile:     filepath.Join(dir, "routing.lock"),
		RulesetCache: filepath.Join(dir, "rulesets"),
		CurrentExit:  filepath.Join(confDir, "current-exit"),
		Client: &http.Client{Transport: fakeRoundTripper{bodies: map[string][]byte{
			ruleset.GeositeURL("telegram"):                                []byte("DOMAIN-SUFFIX,telegram.org\nDOMAIN-SUFFIX,telegram.me\n"),
			"https://clashios.app/static/rules/speedtest-domain-set.yaml": []byte("DOMAIN-SUFFIX,speedtest.net\nDOMAIN-SUFFIX,speedtest.com\n"),
		}}},
	}
	return &d21Tree{dir: dir, mgr: mgr, store: store}
}

func TestD21GeositeAndSpeedtestHitInDecision(t *testing.T) {
	tree := newD21Tree(t, "smart")
	m := tree.mgr
	m.SetRulesStore(tree.store)

	// Before the table is compiled, set-backed rules never match:
	// the decision falls through to FINAL even though the rule
	// text is in cfg.Rules.
	if d := m.Decision("", "telegram.org"); d.Rule != "FINAL" {
		t.Fatalf("before refresh: Decision(telegram.org) rule = %q, want FINAL (unwired table)", d.Rule)
	}

	if err := m.RefreshRules(); err != nil {
		t.Fatalf("RefreshRules: %v", err)
	}
	// The GEOSITE rule hits live, normalised to a RULE-SET with
	// a bare proxy action (fix13): it follows the default exit,
	// which in this tree is DIRECT.
	if d := m.Decision("", "telegram.org"); d.Action != "proxy" || d.Egress != "DIRECT" || d.Rule != "RULE-SET,telegram,proxy" {
		t.Fatalf("Decision(telegram.org) = %+v, want proxy:DIRECT via RULE-SET,telegram,proxy", d)
	}
	if d := m.Decision("", "www.telegram.org"); d.Rule != "RULE-SET,telegram,proxy" {
		t.Fatalf("Decision(www.telegram.org) = %+v, want the RULE-SET rule", d)
	}
	// Built-in default Speedtest RULE-SET (first line) hits live.
	if d := m.Decision("", "www.speedtest.net"); d.Action != "proxy" || d.Egress != "DIRECT" || !strings.HasPrefix(d.Rule, "RULE-SET,https://clashios.app/static/rules/speedtest-domain-set.yaml,proxy") {
		t.Fatalf("Decision(www.speedtest.net) = %+v, want proxy:DIRECT via the Speedtest RULE-SET", d)
	}
	// Plain DOMAIN-SUFFIX rule still hits.
	if d := m.Decision("", "example.com"); d.Action != "DIRECT" || d.Rule != "DOMAIN-SUFFIX,example.com,direct" {
		t.Fatalf("Decision(example.com) = %+v, want DIRECT via DOMAIN-SUFFIX", d)
	}
	// No match falls through to FINAL.
	if d := m.Decision("", "unknown.example.org"); d.Action != "DIRECT" || d.Rule != "FINAL" {
		t.Fatalf("Decision(unknown.example.org) = %+v, want DIRECT via FINAL", d)
	}
}

func TestD21RegenAtomicallyReplacesDecisionTable(t *testing.T) {
	tree := newD21Tree(t, "smart")
	m := tree.mgr
	m.SetRulesStore(tree.store)
	if err := m.RefreshRules(); err != nil {
		t.Fatalf("RefreshRules: %v", err)
	}
	if d := m.Decision("", "telegram.org"); d.Rule != "RULE-SET,telegram,proxy" {
		t.Fatalf("setup: Decision(telegram.org) = %+v", d)
	}
	// SetRules -> Regen -> Store.Apply must swap the table without
	// any explicit RefreshRules call from the caller.
	if err := tree.store.SetRules([]string{"DOMAIN-SUFFIX,example.org,Proxy"}); err != nil {
		t.Fatalf("SetRules: %v", err)
	}
	if d := m.Decision("", "example.org"); d.Action != "proxy" || d.Egress != "DIRECT" || d.Rule != "DOMAIN-SUFFIX,example.org,proxy" {
		t.Fatalf("after SetRules: Decision(example.org) = %+v, want proxy:DIRECT via the new rule", d)
	}
	// The old GEOSITE rule is gone with the old file.
	if d := m.Decision("", "telegram.org"); d.Rule != "FINAL" {
		t.Fatalf("after SetRules: Decision(telegram.org) = %+v, want FINAL (old rule removed)", d)
	}
}

func TestD21RefreshRulesKeepsOldTableOnFailure(t *testing.T) {
	tree := newD21Tree(t, "smart")
	m := tree.mgr
	m.SetRulesStore(tree.store)
	if err := m.RefreshRules(); err != nil {
		t.Fatalf("RefreshRules: %v", err)
	}
	// Break the rules file; the next refresh must fail and leave
	// the previous table live.
	if err := os.WriteFile(tree.store.RulesPath, []byte("BOGUS,,\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.RefreshRules(); err == nil {
		t.Fatal("RefreshRules with a broken rules file should fail")
	}
	if d := m.Decision("", "telegram.org"); d.Rule != "RULE-SET,telegram,proxy" {
		t.Fatalf("after failed refresh: Decision(telegram.org) = %+v, want the previous table", d)
	}
}

func TestD10SetAppKeepsDefaultExit(t *testing.T) {
	m, _ := newTestManager(t)
	ctx := context.Background()
	if _, err := m.AddExit("jp1", testSSURI); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.ApplyCurrentExit(ctx, "jp1"); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.ExitStore().CurrentExit(); got != "jp1" {
		t.Fatalf("current exit = %q, want jp1", got)
	}
	// op_set_app: no mode switch anymore — the app override is
	// set directly and the default exit stays jp1.
	if err := m.SetApp(ctx, "chatgpt", "jp1"); err != nil {
		t.Fatalf("SetApp under a named exit: %v", err)
	}
	if got, _ := m.ExitStore().CurrentExit(); got != "jp1" {
		t.Fatalf("current exit after SetApp = %q, want jp1 (unchanged)", got)
	}
	if got := m.Snapshot().Final; got != "jp1" {
		t.Fatalf("Final after SetApp = %q, want jp1 (unchanged)", got)
	}
	if got := m.Snapshot().DefaultExit; got != "jp1" {
		t.Fatalf("DefaultExit after SetApp = %q, want jp1 (unchanged)", got)
	}
	if got := m.Snapshot().Apps["chatgpt"]; got != "jp1" {
		t.Fatalf("Apps[chatgpt] = %q, want jp1", got)
	}
	// The app override applies under the named default exit.
	if d := m.Decision("chatgpt", "api.openai.com"); d.Action != "jp1" {
		t.Fatalf("Decision(chatgpt, api.openai.com) = %+v, want jp1", d)
	}
	// And it needs no rules file to succeed.
	m2, _ := newTestManager(t)
	if _, err := m2.AddExit("jp1", testSSURI); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m2.ApplyCurrentExit(ctx, "jp1"); err != nil {
		t.Fatal(err)
	}
	if err := m2.SetApp(ctx, "chatgpt", "jp1"); err != nil {
		t.Fatalf("SetApp without a rules file: %v", err)
	}
}

func TestD10DecisionSingleEngine(t *testing.T) {
	// One rule (example.com -> direct) and one app override
	// (chatgpt -> jp1): the single engine answers the same way
	// whatever the default exit is — the rule and the app override
	// apply, and only unmatched traffic falls through to the
	// default exit (FINAL).
	for _, tc := range []struct {
		defExit  string
		domain   string
		appKey   string
		want     string
		wantRule string
	}{
		{"jp1", "example.com", "", "DIRECT", "DOMAIN-SUFFIX,example.com,direct"},
		{"jp1", "api.openai.com", "chatgpt", "jp1", "DOMAIN-SUFFIX,openai.com,proxy:jp1"},
		{"jp1", "unmatched.example", "", "jp1", "FINAL"},
		{"local", "example.com", "", "DIRECT", "DOMAIN-SUFFIX,example.com,direct"},
		{"local", "api.openai.com", "chatgpt", "jp1", "DOMAIN-SUFFIX,openai.com,proxy:jp1"},
		{"local", "unmatched.example", "", "DIRECT", "FINAL"},
	} {
		t.Run(fmt.Sprintf("default=%s/%s", tc.defExit, tc.domain), func(t *testing.T) {
			tree := newD21Tree(t, tc.defExit)
			m := tree.mgr
			// The named default needs the exit to exist before
			// the table compiles: Compile synthesises FINAL from
			// the current-exit file and validates it.
			if _, err := m.AddExit("jp1", testSSURI); err != nil {
				t.Fatal(err)
			}
			tree.store.ExitExists = func(name string) bool {
				return m.ExitStore().Exists(name)
			}
			// Compile the table so the chain resolves the
			// canonical actions (the raw cfg.Rules parsing
			// rejects unresolvable targets the same way, but
			// the compiled table is what the gateway decides
			// through).
			m.SetRulesStore(tree.store)
			if err := m.RefreshRules(); err != nil {
				t.Fatalf("RefreshRules: %v", err)
			}
			if err := m.SetApp(context.Background(), "chatgpt", "jp1"); err != nil {
				t.Fatalf("SetApp: %v", err)
			}
			if d := m.Decision(tc.appKey, tc.domain); d.Action != tc.want || d.Rule != tc.wantRule {
				t.Fatalf("Decision(%q, %q) = %+v, want action %q rule %q", tc.appKey, tc.domain, d, tc.want, tc.wantRule)
			}
		})
	}
}

func TestD16ProxyDomainRunsDNSUpdater(t *testing.T) {
	tree := newD21Tree(t, "smart")
	// P2: ProxyDomain no longer touches mosdns files; the
	// DNSUpdater is still the trailing apply step after Regen.
	updaterCalls := 0
	tree.store.DNSUpdater = func() error {
		updaterCalls++
		return nil
	}
	tree.store.ExitExists = func(name string) bool { return name == "jp1" }
	if err := tree.store.ProxyDomain("example.org", "jp1"); err != nil {
		t.Fatalf("ProxyDomain: %v", err)
	}
	if updaterCalls != 1 {
		t.Fatalf("DNSUpdater calls = %d, want 1 (the trailing apply step)", updaterCalls)
	}
}
