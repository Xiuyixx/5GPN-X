// M14 behaviour-audit tests:对照 REWRITE_INVENTORY.md §4 记载的旧实现语义，
// 用清单里的规则样例验证 Go policy/rules 判定链。fix13: the policy
// map is gone -- the sample rules now carry canonical actions
// (direct / block / proxy / proxy:<Exit>) directly, and a bare
// name that is not a known exit is an error rule, not a category.
// 依据：
//   - lib/rules-default.conf：内置默认规则永远最先（Speedtest RULE-SET）。
//   - 5gpn-next normalizeRuleLocked：direct/direct-out/dir/local -> direct，
//     block/reject/reject-drop -> block；bare exit name -> proxy:<name>。
//   - lib/mihomo-router-config.py：FINAL 必须最后一行；规则按文件顺序首个匹配。
//   - lib/tgbot.py APP_CATALOG + op_set_app：应用分流是规则层之上的覆盖。
package policy

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// auditChain builds an Engine over the inventory sample rule file:
// default speedtest rule-set first, then the sample rules, FINAL last.
func auditChain(t *testing.T) *Engine {
	t.Helper()
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "jp1", Type: "socks5"})
	cfg.Final = "direct"
	lines := append(rules.DefaultRules(),
		"DOMAIN-SUFFIX,google.com,proxy:jp1",
		"DOMAIN,mail.example.com,direct",
		"DOMAIN-KEYWORD,telegram,proxy:jp1",
		"RULE-SET,google,proxy:jp1",
		"IP-CIDR,1.2.3.0/24,block",
		"FINAL,direct",
	)
	table, err := rules.ParseTable(lines, func(string) bool { return true },
		func(kind rules.Kind, value string) (*ruleset.Set, error) {
			switch value {
			case "google":
				// The geosite list, now a RULE-SET by name.
				return ruleset.SetFromPayload([]string{"DOMAIN-SUFFIX,google.com", "DOMAIN-SUFFIX,googleapis.com"}), nil
			default:
				// Speedtest default set: speedtest.net only.
				return ruleset.SetFromPayload([]string{"DOMAIN-SUFFIX,speedtest.net"}), nil
			}
		})
	if err != nil {
		t.Fatalf("ParseTable(sample): %v", err)
	}
	return NewChain(cfg, ChainOptions{Table: table,
		ExitExists: func(name string) bool { return name == "jp1" }})
}

func TestM14InventoryRuleDecisions(t *testing.T) {
	e := auditChain(t)
	cases := []struct {
		domain string
		action string
		egress string
	}{
		{"www.google.com", "jp1", "jp1"},         // DOMAIN-SUFFIX, proxy:jp1 (action is the exit name)
		{"mail.example.com", "DIRECT", ""},       // exact DOMAIN, direct
		{"telegram.org", "jp1", "jp1"},           // DOMAIN-KEYWORD telegram
		{"www.speedtest.net", "proxy", "DIRECT"}, // built-in default RULE-SET (first), bare proxy follows the default exit (DIRECT here) but stays a proxy decision (P1)
		{"unknown.example.org", "DIRECT", ""},    // no match -> FINAL direct
	}
	for _, tc := range cases {
		got := e.Match("", tc.domain)
		if got.Action != tc.action || got.Egress != tc.egress {
			t.Errorf("Match(%q) = %#v, want action=%q egress=%q (rule %q)", tc.domain, got, tc.action, tc.egress, got.Rule)
		}
	}
	// IP-CIDR: 1.2.3.4 falls in 1.2.3.0/24 -> block -> REJECT; outside -> FINAL.
	if got := e.MatchIP("", netip.MustParseAddr("1.2.3.4")); got.Action != "REJECT" {
		t.Errorf("MatchIP(1.2.3.4) = %q, want REJECT", got.Action)
	}
	if got := e.MatchIP("", netip.MustParseAddr("9.9.9.9")); got.Action != "DIRECT" {
		t.Errorf("MatchIP(9.9.9.9) = %q, want DIRECT (FINAL)", got.Action)
	}
}

func TestM14DefaultRulesAreFirst(t *testing.T) {
	def := rules.DefaultRules()
	if len(def) == 0 || !strings.HasPrefix(def[len(def)-1],
		"RULE-SET,https://clashios.app/static/rules/speedtest-domain-set.yaml,proxy") {
		t.Fatalf("DefaultRules = %v, want the speedtest RULE-SET line (lib/rules-default.conf)", def)
	}
}

func TestM14CanonicalActionMatchesRouterConfig(t *testing.T) {
	// The router-config target() semantics, now expressed as
	// canonical actions (5gpn-next normalizeRuleLocked): the
	// first switch folds the direct/block spellings, a bare exit
	// name becomes proxy:<name>, and an unknown name is an error.
	// "local" is a spelling of the direct egress here (5GPN-X
	// keeps it as a synonym; 5gpn-next has no local).
	canonical := func(in string) (string, error) {
		return rules.CanonicalAction(in, rules.NormalizeOptions{ExitCanonical: func(name string) (string, bool) {
			if name == "jp1" {
				return name, true
			}
			return "", false
		}, ExitNames: []string{"jp1"}})
	}
	for _, in := range []string{"direct", "direct-out", "dir", "local", "DIRECT"} {
		if got, err := canonical(in); err != nil || got != "direct" {
			t.Errorf("CanonicalAction(%q) = %q, %v, want direct", in, got, err)
		}
	}
	for _, in := range []string{"block", "reject", "reject-drop"} {
		if got, err := canonical(in); err != nil || got != "block" {
			t.Errorf("CanonicalAction(%q) = %q, %v, want block", in, got, err)
		}
	}
	if got, err := canonical("jp1"); err != nil || got != "proxy:jp1" {
		t.Errorf("CanonicalAction(jp1) = %q, %v, want proxy:jp1", got, err)
	}
	if got, err := canonical("proxy:jp1"); err != nil || got != "proxy:jp1" {
		t.Errorf("CanonicalAction(proxy:jp1) = %q, %v, want proxy:jp1", got, err)
	}
	if got, err := canonical("proxy:DIRECT"); err != nil || got != "proxy:DIRECT" {
		t.Errorf("CanonicalAction(proxy:DIRECT) = %q, %v, want proxy:DIRECT", got, err)
	}
	if _, err := canonical("no-such-exit"); err == nil {
		t.Error("CanonicalAction(unknown exit): want error, got nil")
	}
	if got, err := canonical(""); err != nil || got != "proxy" {
		t.Errorf("CanonicalAction(empty) = %q, %v, want proxy (bare proxy = default exit)", got, err)
	}
}

func TestM14FinalMustBeLast(t *testing.T) {
	_, err := rules.ParseTable([]string{"FINAL,direct", "DOMAIN-SUFFIX,example.com,Proxy"},
		func(string) bool { return true }, nil)
	if err == nil {
		t.Error("ParseTable: rule after FINAL accepted, want error (FINAL must be last)")
	}
	_, err = rules.ParseTable([]string{"DOMAIN-SUFFIX,example.com,Proxy", "FINAL,direct", "FINAL,block"},
		func(string) bool { return true }, nil)
	if err == nil {
		t.Error("ParseTable: second FINAL accepted, want error")
	}
}

func TestM14UnresolvableCategory(t *testing.T) {
	// Old behaviour (mihomo-router-config.py target()): an unknown
	// exit/category makes config generation die() — loud, no traffic.
	// Go behaviour: decideRule returns Decision{Action: "", Err: ...};
	// the Gateway drops that connection fail-closed (N2: pickDialer
	// never falls back to DIRECT for an empty action or an unknown
	// egress). Pin the policy half of that difference here.
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "jp1", Type: "socks5"})
	cfg.Final = "direct"
	table, err := rules.ParseTable([]string{"DOMAIN-SUFFIX,example.com,NoSuchCat", "FINAL,direct"},
		func(string) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := NewChain(cfg, ChainOptions{Table: table,
		ExitExists: func(name string) bool { return name == "jp1" }})
	got := e.Match("", "www.example.com")
	if got.Action != "" || got.Err == nil {
		t.Fatalf("unresolvable exit: got Action=%q Err=%v, want Action=\"\" with Err set", got.Action, got.Err)
	}
}

func TestM14AppOverrideAfterRules(t *testing.T) {
	// Inventory + tgbot.py: app override applies when no rule matches;
	// a matching rule wins over the app override (rules are checked first).
	e := auditChain(t)
	cfg := config.Default()
	_ = cfg
	e2 := e
	// chatgpt -> DIRECT via app override, no rule matches openai.com.
	cfg2 := config.Default()
	cfg2.Egress = append(cfg2.Egress, config.EgressConfig{Name: "jp1", Type: "socks5"})
	cfg2.Final = "jp1"
	cfg2.Apps["chatgpt"] = "DIRECT"
	eng := New(cfg2)
	if got := eng.Match("chatgpt", "api.openai.com"); got.Action != "proxy" || got.Egress != "DIRECT" {
		t.Errorf("app override chatgpt/openai.com = %#v, want proxy:DIRECT", got)
	}
	// But a rule for the same domain wins over the app override.
	if got := e2.Match("chatgpt", "www.google.com"); got.Action != "jp1" || got.Egress != "jp1" {
		t.Errorf("rule should beat app override: Match(chatgpt, www.google.com) = %#v, want proxy:jp1", got)
	}
}
