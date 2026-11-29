package policy

import (
	"context"
	"net/netip"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
)

// fix13 agreement tests: the DoT decision (dns.Decider via
// Engine.Decide / ShortCircuit / DecideResolved) and the takeover
// decision (Engine.Match / MatchContext / MatchResolved, the path
// Manager.DecisionContext and the gateway pickDialer use) must
// agree for every decision class, because both read the same
// compiled engine. A disagreement here is a split that answers
// one IP on DoT and dials another way on takeover -- the class of
// bug fix8/fix12 chased for days.
//
// The test pins the decision ORDER too: custom rules beat app
// rules beat GoogleFix beat BuiltinPost (domestic) beat FINAL,
// and BuiltinPre beats user rules.

func agreementEngine(t *testing.T) *Engine {
	t.Helper()
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress,
		config.EgressConfig{Name: "WTT", Type: "socks5"},
		config.EgressConfig{Name: "HK", Type: "socks5"},
	)
	cfg.Final = "proxy:WTT"
	cfg.Apps["chatgpt"] = "DIRECT"
	cfg.Apps["claude"] = "DIRECT"
	cfg.Apps["netflix"] = "WTT"
	// Custom rules: one shadowing an app domain, one block, one
	// direct. (No IP-CIDR rule here: a non-private IP-CIDR rule
	// before the app rules makes the pure-domain short-circuit
	// bail for every domain -- by design, since a domain
	// resolving into that CIDR would match it. IP literals are
	// covered by TestAgreementIPLiteralClasses on its own
	// engine.)
	cfg.Rules = []string{
		"DOMAIN-SUFFIX,claude.ai,block",
		"DOMAIN-SUFFIX,shadow.example,direct",
	}
	eng, _ := compileWithBuiltinSets(t, cfg)
	return eng
}

func TestAgreementDoTTakeover(t *testing.T) {
	ctx := context.Background()
	eng := agreementEngine(t)

	type want struct {
		action string
		egress string
		realIP bool // DoT may answer the real upstream IP
		rule   string
	}
	cases := []struct {
		name   string
		domain string
		addrs  []netip.Addr // nil: pure-domain short-circuit path
		want   want
	}{
		// Custom rule beats the app split (claude.ai is an app
		// domain, but the custom block wins).
		{"custom-beats-app", "claude.ai", nil, want{"REJECT", "", false, "DOMAIN-SUFFIX,claude.ai,block"}},
		{"custom-beats-app-sub", "api.claude.ai", nil, want{"REJECT", "", false, "DOMAIN-SUFFIX,claude.ai,block"}},
		// App split: chatgpt -> DIRECT is proxy:DIRECT (fix13).
		// DoT synthesises the gateway IP; the gateway dials
		// direct. The site sees the server IP, never the
		// phone's IP and never the proxy exit's IP.
		{"app-direct", "chatgpt.com", nil, want{"proxy", "DIRECT", false, "DOMAIN-SUFFIX,chatgpt.com,proxy:DIRECT"}},
		{"app-direct-sub", "api.openai.com", nil, want{"proxy", "DIRECT", false, "DOMAIN-SUFFIX,openai.com,proxy:DIRECT"}},
		// App split to a named exit.
		{"app-proxy", "netflix.com", nil, want{"WTT", "WTT", false, "DOMAIN-SUFFIX,netflix.com,proxy:WTT"}},
		// Custom direct rule: real IP, Index >= 0.
		{"custom-direct", "shadow.example", nil, want{"DIRECT", "", true, "DOMAIN-SUFFIX,shadow.example,direct"}},
		// GoogleFix beats BuiltinPost: dl.google.com is in the
		// cn-domain fixture, but it still goes proxy.
		{"googlefix-beats-domestic", "dl.google.com", nil, want{"WTT", "WTT", false, "DOMAIN-SUFFIX,dl.google.com,proxy"}},
		// Domestic: cn-domain list -> direct with a real IP.
		{"domestic-set", "baidu.com", nil, want{"DIRECT", "", true, "RULE-SET,cn-domain,direct"}},
		{"domestic-cn-tld", "anything.cn", nil, want{"DIRECT", "", true, "RULE-SET,cn-domain,direct"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Takeover path (pure domain).
			m := eng.Match("", tc.domain)
			if m.Action != tc.want.action || m.Egress != tc.want.egress || m.Rule != tc.want.rule {
				t.Fatalf("Match(%q) = %#v, want action=%q egress=%q rule=%q", tc.domain, m, tc.want.action, tc.want.egress, tc.want.rule)
			}
			// DoT path: short-circuit (no DNS involved).
			dd, ok := eng.ShortCircuit(tc.domain, 443)
			if !ok {
				t.Fatalf("ShortCircuit(%q) missed, want a pure-domain hit", tc.domain)
			}
			if dd.Action != tc.want.action || dd.Egress != tc.want.egress || dd.Rule != tc.want.rule {
				t.Fatalf("ShortCircuit(%q) = %#v, want action=%q egress=%q rule=%q", tc.domain, dd, tc.want.action, tc.want.egress, tc.want.rule)
			}
			if dd.RealIP() != tc.want.realIP {
				t.Fatalf("ShortCircuit(%q).RealIP() = %v, want %v", tc.domain, dd.RealIP(), tc.want.realIP)
			}
			// DoT full path (Decide) agrees too: the short
			// circuit fires before any resolution is needed.
			dfull := eng.Decide(ctx, tc.domain, 443)
			if dfull.Action != tc.want.action || dfull.Egress != tc.want.egress || dfull.RealIP() != tc.want.realIP {
				t.Fatalf("Decide(%q) = %#v, want action=%q egress=%q realIP=%v", tc.domain, dfull, tc.want.action, tc.want.egress, tc.want.realIP)
			}
		})
	}

	// Resolved-path cases (no network: the caller supplies the
	// addresses, as DoT does with its real upstream answer).
	resolved := []struct {
		name   string
		domain string
		addrs  []netip.Addr
		want   want
	}{
		// GEOIP second net: a domain in neither list, resolving
		// to a CN address, is direct.
		{"geoip-cn", "leak.example", []netip.Addr{netip.MustParseAddr("58.60.9.47")}, want{"DIRECT", "", true, "GEOIP,CN,direct"}},
		// Same domain, foreign address: no GEOIP hit, FINAL.
		{"geoip-foreign-final", "leak.example", []netip.Addr{netip.MustParseAddr("8.8.8.8")}, want{"WTT", "WTT", false, "FINAL"}},
		// Unmatched foreign: FINAL (proxy:WTT), Index -1, so
		// DoT synthesises even though the egress is a proxy.
		{"unmatched-final", "example.net", []netip.Addr{netip.MustParseAddr("93.184.216.34")}, want{"WTT", "WTT", false, "FINAL"}},
		// A domestic IP cannot rescue a foreign domain that a
		// domain rule already sent to proxy: the app rule
		// matched first, GEOIP never runs.
		{"app-beats-geoip", "chatgpt.com", []netip.Addr{netip.MustParseAddr("58.60.9.47")}, want{"proxy", "DIRECT", false, "DOMAIN-SUFFIX,chatgpt.com,proxy:DIRECT"}},
	}
	for _, tc := range resolved {
		t.Run(tc.name, func(t *testing.T) {
			m := eng.MatchResolved(TargetFromHostPort(tc.domain, 443), tc.addrs)
			if m.Action != tc.want.action || m.Egress != tc.want.egress || m.Rule != tc.want.rule {
				t.Fatalf("MatchResolved(%q) = %#v, want action=%q egress=%q rule=%q", tc.domain, m, tc.want.action, tc.want.egress, tc.want.rule)
			}
			d := eng.DecideResolved(tc.domain, 443, tc.addrs)
			if d.Action != tc.want.action || d.Egress != tc.want.egress || d.Rule != tc.want.rule {
				t.Fatalf("DecideResolved(%q) = %#v, want action=%q egress=%q rule=%q", tc.domain, d, tc.want.action, tc.want.egress, tc.want.rule)
			}
			if d.RealIP() != tc.want.realIP {
				t.Fatalf("DecideResolved(%q).RealIP() = %v, want %v", tc.domain, d.RealIP(), tc.want.realIP)
			}
		})
	}
}

// TestAgreementFinalDirectSynthesises pins the FINAL-direct
// invariant: an unmatched domain with a direct FINAL is a direct
// decision with Index -1, so DoT synthesises the gateway IP
// instead of handing out the real IP (the phone would then
// connect directly from the cellular network and fail).
func TestAgreementFinalDirectSynthesises(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "direct"
	eng, _ := compileWithBuiltinSets(t, cfg)
	d := eng.MatchResolved(TargetFromHostPort("unmatched.example", 443), []netip.Addr{netip.MustParseAddr("93.184.216.34")})
	if !d.IsDirect() || d.Index != -1 {
		t.Fatalf("MatchResolved = %#v, want FINAL direct with Index -1", d)
	}
	dd := eng.DecideResolved("unmatched.example", 443, []netip.Addr{netip.MustParseAddr("93.184.216.34")})
	if dd.RealIP() {
		t.Fatalf("DecideResolved.RealIP() = true for a FINAL direct, must synthesise")
	}
}

// TestAgreementIPLiteralClasses pins the IP-literal decision
// classes both paths share: BuiltinPre (private direct,
// self-connect block), a custom IP-CIDR rule, and FINAL.
func TestAgreementIPLiteralClasses(t *testing.T) {
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "WTT", Type: "socks5"})
	cfg.Final = "proxy:WTT"
	cfg.Rules = []string{"IP-CIDR,1.2.3.0/24,block"}
	eng, _ := compileWithBuiltinSets(t, cfg)
	cases := []struct {
		ip     string
		action string
		rule   string
	}{
		{"10.1.2.3", "DIRECT", "IP-CIDR,10.0.0.0/8,direct"},
		{"172.22.0.1", "REJECT", "IP-CIDR,172.22.0.0/16,block"},
		{"1.2.3.4", "REJECT", "IP-CIDR,1.2.3.0/24,block"},
		{"9.9.9.9", "WTT", "FINAL"},
	}
	for _, tc := range cases {
		m := eng.MatchIP("", netip.MustParseAddr(tc.ip))
		if m.Action != tc.action || m.Rule != tc.rule {
			t.Fatalf("MatchIP(%s) = %#v, want action=%q rule=%q", tc.ip, m, tc.action, tc.rule)
		}
	}
}
