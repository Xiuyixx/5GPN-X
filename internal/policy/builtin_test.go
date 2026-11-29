package policy

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// fixtureBuiltinSets builds the two builtin sets the way
// ruleset.LoadBuiltinSets does (ParseClassical -> SetFromPayload),
// with a small cn-domain that exercises the interesting shapes:
// a bare "cn" TLD entry, a full: exact entry, and a GoogleFix domain
// deliberately listed as domestic (GoogleFix must still win).
func fixtureBuiltinSets(t *testing.T) map[string]*ruleset.Set {
	t.Helper()
	cn := ruleset.SetFromPayload(ruleset.ParseClassical(`baidu.com
cn
full:exact.example
dl.google.com
`))
	geo := ruleset.SetFromPayload(ruleset.ParseClassical(`58.32.0.0/11
122.14.192.0/18
`))
	return map[string]*ruleset.Set{"cn-domain": cn, "geoip:cn": geo}
}

func compileWithBuiltinSets(t *testing.T, cfg config.Config) (*Engine, []string) {
	t.Helper()
	var skipped []string
	eng, err := Compile(CompileOptions{
		Config: cfg,
		Sets:   fixtureBuiltinSets(t),
		Logf: func(format string, args ...any) {
			skipped = append(skipped, fmt.Sprintf(format, args...))
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return eng, skipped
}

func TestBuiltinPostHitsAndSkipLogGone(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "direct"
	eng, skipped := compileWithBuiltinSets(t, cfg)

	// The BuiltinPost rules must compile: no skip log for them.
	for _, s := range skipped {
		if strings.Contains(s, `skip rule "RULE-SET,cn-domain,direct"`) ||
			strings.Contains(s, `skip rule "GEOIP,cn,direct"`) {
			t.Fatalf("BuiltinPost rule skipped: %v", skipped)
		}
	}
	if !eng.DomesticRulesReady() {
		t.Fatal("DomesticRulesReady must be true with both sets loaded")
	}

	// The three acceptance domains are direct via RULE-SET,cn-domain
	// (the bare "cn" entry covers every .cn domain), with an
	// explicit rule index so DoT returns the real IP.
	for _, host := range []string{"qualcomm.cn", "www.qualcomm.cn", "qpic.cn", "bytecdn.cn", "baidu.com"} {
		d := eng.Match("", host)
		if !d.IsDirect() || d.Index < 0 || d.Rule != "RULE-SET,cn-domain,direct" {
			t.Fatalf("Match(%s) = %+v, want direct via RULE-SET,cn-domain,direct", host, d)
		}
		if !RealIPForClient(d) {
			t.Fatalf("Match(%s) must be real-IP eligible (Index >= 0)", host)
		}
	}
	// Foreign domains fall through to FINAL (direct, Index -1:
	// DoT must synthesise, not hand out the real IP).
	d := eng.Match("", "google.com")
	if !d.IsDirect() || d.Index != -1 || RealIPForClient(d) {
		t.Fatalf("Match(google.com) = %+v, want FINAL direct (Index -1, no real IP)", d)
	}
}

func TestBuiltinGeoIPSecondNet(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "direct"
	eng, _ := compileWithBuiltinSets(t, cfg)

	// A domain in neither list, resolving to a CN address, is
	// direct via GEOIP,cn (the second net). Use a neutral hostname:
	// qpic.cn itself would hit the cn-domain "cn" entry first,
	// which is correct — GEOIP is only the fallback for names the
	// list misses.
	d := eng.MatchResolved(TargetFromHostPort("leak.example", 443), []netip.Addr{netip.MustParseAddr("58.60.9.47")})
	if !d.IsDirect() || d.Rule != "GEOIP,CN,direct" || d.Index < 0 {
		t.Fatalf("MatchResolved(leak.example, 58.60.9.47) = %+v, want GEOIP,CN direct", d)
	}
	// Same domain, foreign address: no GEOIP hit, falls to FINAL.
	d = eng.MatchResolved(TargetFromHostPort("leak.example", 443), []netip.Addr{netip.MustParseAddr("8.8.8.8")})
	if d.Index != -1 {
		t.Fatalf("MatchResolved(leak.example, 8.8.8.8) = %+v, want FINAL", d)
	}
	// qualcomm.cn's address is US-registered (not in geoip:cn), so
	// the GEOIP net alone would miss it — the cn-domain "cn" entry
	// is what makes it direct (see TestBuiltinPostHits...).
	d = eng.MatchResolved(TargetFromHostPort("qualcomm.cn", 443), []netip.Addr{netip.MustParseAddr("129.46.98.196")})
	if !d.IsDirect() || d.Rule != "RULE-SET,cn-domain,direct" {
		t.Fatalf("MatchResolved(qualcomm.cn, 129.46.98.196) = %+v, want RULE-SET,cn-domain direct", d)
	}
}

func TestBuiltinOrderDoHBeatsUserRules(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "direct"
	cfg.Rules = []string{"DOMAIN-SUFFIX,dns.google.com,proxy:HK", "DOMAIN,google.com,block"}
	eng, _ := compileWithBuiltinSets(t, cfg)

	// BuiltinDoHBlock outranks every user rule.
	for _, host := range []string{"dns.google", "dns.google.com", "sub.dns.google"} {
		d := eng.Match("", host)
		if !d.IsBlock() {
			t.Fatalf("Match(%s) = %+v, want block (DoH block beats user rules)", host, d)
		}
	}
	// A user block rule still applies to anything not built-in.
	if d := eng.Match("", "google.com"); !d.IsBlock() {
		t.Fatalf("Match(google.com) = %+v, want user block", d)
	}
}

func TestBuiltinOrderGoogleFixBeatsBuiltinPost(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "HK" // named foreign exit fills bare "proxy"
	cfg.Egress = []config.EgressConfig{{Name: "DIRECT", Type: "direct"}, {Name: "HK", Type: "socks5", Addr: "127.0.0.1:1080"}}
	eng, _ := compileWithBuiltinSets(t, cfg)

	// dl.google.com is deliberately IN the cn-domain fixture, but
	// BuiltinGoogleFix sits before BuiltinPost: it must go proxy
	// via the default foreign exit, never direct.
	d := eng.Match("", "dl.google.com")
	if d.Action != "HK" || d.Rule != "DOMAIN-SUFFIX,dl.google.com,proxy" {
		t.Fatalf("Match(dl.google.com) = %+v, want proxy via HK (GoogleFix beats BuiltinPost)", d)
	}
}

func TestBuiltinPreClientSubnetBlocked(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "direct"
	eng, _ := compileWithBuiltinSets(t, cfg)

	// The client subnet itself is blocked (self-connect): even a
	// user rule cannot override BuiltinPre.
	d := eng.MatchIP("", netip.MustParseAddr("172.22.0.1"))
	if !d.IsBlock() {
		t.Fatalf("MatchIP(172.22.0.1) = %+v, want block", d)
	}
	// Private networks are direct.
	d = eng.MatchIP("", netip.MustParseAddr("10.1.2.3"))
	if !d.IsDirect() || d.Index < 0 {
		t.Fatalf("MatchIP(10.1.2.3) = %+v, want direct", d)
	}
}

func TestBuiltinPostMissingSetsSkipsAndValveFallsBack(t *testing.T) {
	// No sets at all (non-nil empty map arms the valve, per
	// SetBuiltinSets): BuiltinPost rules are skipped with a log,
	// and a proxy FINAL falls back to DIRECT at runtime.
	var logs []string
	eng, err := Compile(CompileOptions{
		Config: func() config.Config { c := config.Default(); c.Final = "HK"; return c }(),
		Sets:   map[string]*ruleset.Set{},
		Logf: func(format string, args ...any) {
			logs = append(logs, fmt.Sprintf(format, args...))
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	sawSkip := false
	for _, s := range logs {
		if strings.Contains(s, `skip rule "RULE-SET,cn-domain,direct"`) {
			sawSkip = true
		}
	}
	if !sawSkip {
		t.Fatalf("expected a skip log for RULE-SET,cn-domain without sets, got %v", logs)
	}
	if eng.DomesticRulesReady() {
		t.Fatal("DomesticRulesReady must be false with no sets")
	}
	if got := eng.Final(); !got.IsDirect() || !eng.FinalWasFallback() {
		t.Fatalf("FINAL = %+v fallback=%v, want runtime DIRECT fallback", got, eng.FinalWasFallback())
	}
	if eng.ConfiguredFinal().Action != "HK" {
		t.Fatalf("ConfiguredFinal = %+v, want HK kept", eng.ConfiguredFinal())
	}
	// ... and recovers when the sets arrive (next reload).
	eng2, _ := compileWithBuiltinSets(t, func() config.Config { c := config.Default(); c.Final = "HK"; return c }())
	if eng2.FinalWasFallback() || eng2.Final().Action != "HK" {
		t.Fatalf("FINAL with sets = %+v fallback=%v, want HK, no fallback", eng2.Final(), eng2.FinalWasFallback())
	}
}

// P1: with FINAL=direct, a bare proxy rule (GoogleFix) must stay a
// proxy decision — never fold into DIRECT. DoT synthesises it to
// the gateway IP (RealIP false); the gateway then dials it out
// directly via Egress DIRECT.
func TestBuiltinGoogleFixStaysProxyWhenFinalIsDirect(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "direct"
	eng, _ := compileWithBuiltinSets(t, cfg)

	d := eng.Match("", "dl.google.com")
	if d.Action != "proxy" || d.Egress != "DIRECT" || d.Rule != "DOMAIN-SUFFIX,dl.google.com,proxy" {
		t.Fatalf("Match(dl.google.com) = %+v, want proxy via DIRECT egress (P1)", d)
	}
	if RealIPForClient(d) {
		t.Fatalf("RealIPForClient(%+v) must be false: a proxy decision never answers a real IP", d)
	}
	// The dns.Decider mapping carries the same decision.
	dd := eng.Decide(context.Background(), "dl.google.com", 443)
	if dd.Action != "proxy" || dd.Egress != "DIRECT" || dd.RealIP() {
		t.Fatalf("Decide(dl.google.com) = %+v, want proxy/DIRECT, RealIP false", dd)
	}
	// A genuine direct rule still answers a real IP.
	d = eng.Match("", "push.apple.com")
	if !d.IsDirect() || !RealIPForClient(d) {
		t.Fatalf("push.apple.com = %+v, want explicit direct with RealIP true", d)
	}
	// And FINAL fallthrough (Index -1) still synthesises.
	d = eng.Match("", "unmatched.example")
	if !d.IsDirect() || d.Index != -1 || RealIPForClient(d) {
		t.Fatalf("unmatched = %+v, want DIRECT FINAL with RealIP false", d)
	}
}
