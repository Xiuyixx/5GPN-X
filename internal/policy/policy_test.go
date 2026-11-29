package policy

import (
	"net/netip"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
)

func TestApplicationOverridesDefault(t *testing.T) {
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "WTT", Type: "socks5"})
	cfg.Final = "WTT"
	cfg.Apps["chatgpt"] = "DIRECT"
	engine := New(cfg)
	// App -> DIRECT is proxy:DIRECT in 5gpn-next: the phone goes
	// through the gateway, the gateway dials direct, and the site
	// sees the server IP -- not the phone's IP.
	if got := engine.Match("chatgpt", "api.openai.com"); got.Action != "proxy" || got.Egress != "DIRECT" {
		t.Fatalf("app action = %#v, want proxy:DIRECT", got)
	}
	if got := engine.Match("", "example.net"); got.Action != "WTT" {
		t.Fatalf("default action = %#v", got)
	}
}

// TestCanonicalActionTargets pins the rewritten target model:
// a rule action is canonical (direct / block / proxy /
// proxy:<Exit>) and the engine reports it as-is -- a proxy rule
// carries Action "proxy" with the exit in Egress, a direct rule
// carries Action "DIRECT", a block rule "REJECT". There is no
// policy map: a bare name that is not a known exit is an error
// rule, not a category lookup.
func TestCanonicalActionTargets(t *testing.T) {
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "WTT", Type: "socks5"}, config.EgressConfig{Name: "HK", Type: "socks5"})
	cfg.Final = "direct"
	exists := func(name string) bool { return name == "WTT" || name == "HK" }
	table, err := rules.ParseTable([]string{
		"DOMAIN-SUFFIX,direct.example,direct",
		"DOMAIN-SUFFIX,block.example,block",
		"DOMAIN-SUFFIX,wtt.example,proxy:WTT",
		"DOMAIN-SUFFIX,hk.example,HK",
		"DOMAIN-SUFFIX,def.example,proxy",
		"FINAL,direct",
	}, func(string) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	eng := NewChain(cfg, ChainOptions{Table: table, ExitExists: exists})
	cases := []struct {
		domain string
		action string
		egress string
	}{
		{"direct.example", "DIRECT", ""},
		{"block.example", "REJECT", ""},
		{"wtt.example", "WTT", "WTT"}, // proxy:<exit> carries the exit as its action
		{"hk.example", "HK", "HK"},
		{"def.example", "proxy", "DIRECT"}, // bare proxy follows the default exit (DIRECT here) but stays a proxy decision (P1)
		{"other.example", "DIRECT", ""},    // FINAL
	}
	for _, tc := range cases {
		got := eng.Match("", tc.domain)
		if got.Action != tc.action || got.Egress != tc.egress || got.Err != nil {
			t.Errorf("Match(%q) = %#v, want action=%q egress=%q", tc.domain, got, tc.action, tc.egress)
		}
	}
}

// TestCanonicalActionValidation pins the write-time rejection:
// an action naming an unknown exit never reaches the engine as a
// rule -- ParseTable canonicalises it to proxy:<name> and the
// engine turns it into a fail-closed error rule at match time.
func TestCanonicalActionValidation(t *testing.T) {
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "WTT", Type: "socks5"})
	cfg.Final = "direct"
	exists := func(name string) bool { return name == "WTT" }
	table, err := rules.ParseTable([]string{
		"DOMAIN-SUFFIX,bad.example,proxy:Nope",
		"FINAL,direct",
	}, func(string) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	eng := NewChain(cfg, ChainOptions{Table: table, ExitExists: exists})
	got := eng.Match("", "bad.example")
	if got.Err == nil {
		t.Fatalf("bad.example = %#v, want an error rule (fail-closed)", got)
	}
	if got.Action != "" {
		t.Fatalf("bad.example action = %q, want empty (fail-closed)", got.Action)
	}
}

func TestChainDecision(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "HK"
	table, err := rules.ParseTable([]string{
		"DOMAIN-SUFFIX,example.com,proxy:WTT",
		"IP-CIDR,10.0.0.0/8,direct",
		"FINAL,proxy:WTT",
	}, func(string) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	exists := func(name string) bool { return name == "WTT" || name == "HK" }
	eng := NewChain(cfg, ChainOptions{Table: table, ExitExists: exists})
	// Rule match -> proxy:WTT (action is the exit name).
	d := eng.Match("app", "www.example.com")
	if d.Action != "WTT" || d.Egress != "WTT" || d.Err != nil {
		t.Fatalf("example.com -> %#v err %v", d, d.Err)
	}
	// IP literal -> IP chain -> direct.
	d = eng.MatchIP("app", netip.MustParseAddr("10.1.2.3"))
	if d.Action != "DIRECT" || d.Err != nil {
		t.Fatalf("10.1.2.3 -> %q err %v", d.Action, d.Err)
	}
	// No rule matches -> default = FINAL (proxy:WTT).
	d = eng.Match("app", "other.example")
	if d.Action != "WTT" || d.Err != nil {
		t.Fatalf("other.example -> %q err %v", d.Action, d.Err)
	}
	// App override wins over the default for a known app domain.
	cfg2 := config.Default()
	cfg2.Final = "HK"
	cfg2.Apps["chatgpt"] = "HK"
	eng2 := NewChain(cfg2, ChainOptions{Table: table, ExitExists: exists})
	d = eng2.Match("chatgpt", "api.openai.com")
	if d.Action != "HK" || d.Egress != "HK" {
		t.Fatalf("app override -> %#v, want proxy:HK", d)
	}
	// A matched rule whose exit cannot resolve yields an Err.
	bad, err := rules.ParseTable([]string{"DOMAIN-SUFFIX,bad.example,proxy:Nope"}, func(string) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	eng3 := NewChain(cfg, ChainOptions{Table: bad, ExitExists: func(string) bool { return false }})
	d = eng3.Match("app", "bad.example")
	if d.Err == nil {
		t.Fatalf("bad.example -> %q, want Err", d.Action)
	}
}

func TestMatchIPAppOverride(t *testing.T) {
	// 5gpn-next: an IP literal has no domain to match against the
	// app's Core suffixes, and there is no per-app fallback for
	// it -- it runs BuiltinPre -> GEOIP -> FINAL. A matching IP
	// rule still wins over everything else.
	cfg := config.Default()
	cfg.Final = "HK"
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "WTT", Type: "socks5"}, config.EgressConfig{Name: "HK", Type: "socks5"})
	cfg.Apps["chatgpt"] = "WTT"
	table, err := rules.ParseTable([]string{
		"IP-CIDR,10.0.0.0/8,direct",
		"FINAL,HK",
	}, func(string) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	exists := func(name string) bool { return name == "WTT" || name == "HK" }
	eng := NewChain(cfg, ChainOptions{Table: table, ExitExists: exists})
	// IP rule wins.
	if d := eng.MatchIP("chatgpt", netip.MustParseAddr("10.1.2.3")); d.Action != "DIRECT" {
		t.Fatalf("MatchIP(chatgpt, 10.1.2.3) = %q, want DIRECT (IP rule)", d.Action)
	}
	// No IP rule matches: FINAL, not the app override.
	if d := eng.MatchIP("chatgpt", netip.MustParseAddr("9.9.9.9")); d.Action != "HK" {
		t.Fatalf("MatchIP(chatgpt, 9.9.9.9) = %q, want HK (FINAL, no app fallback for IP literals)", d.Action)
	}
	// No app override for this key: FINAL.
	if d := eng.MatchIP("other", netip.MustParseAddr("9.9.9.9")); d.Action != "HK" {
		t.Fatalf("MatchIP(other, 9.9.9.9) = %q, want HK (FINAL)", d.Action)
	}
}
