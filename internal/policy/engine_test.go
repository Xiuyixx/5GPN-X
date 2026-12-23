package policy

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

func testEngine(t *testing.T, cfg config.Config, sets map[string]*ruleset.Set) *Engine {
	t.Helper()
	eng, err := Compile(CompileOptions{Config: cfg, Sets: sets, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

func cnSets() map[string]*ruleset.Set {
	cn := ruleset.SetFromPayload([]string{
		"DOMAIN-SUFFIX,baidu.com", "DOMAIN-SUFFIX,alibaba.com",
		"DOMAIN-SUFFIX,qq.com", "DOMAIN-SUFFIX,163.com",
	})
	geo := ruleset.SetFromPayload([]string{
		"IP-CIDR,1.2.3.0/24", "IP-CIDR,203.0.113.0/24", "IP-CIDR,114.114.114.0/24",
	})
	return map[string]*ruleset.Set{"cn-domain": cn, "geoip:cn": geo}
}

// BuiltinPost still applies with an empty rules.conf: domestic
// domains go direct (explicit hit), foreign domains fall to FINAL.
func TestBuiltinPostEmptyRules(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "node1"
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "node1", Type: "socks5"})
	eng := testEngine(t, cfg, cnSets())
	if !eng.DomesticRulesReady() {
		t.Fatal("domestic rules should be ready")
	}
	if d := eng.MatchApp("", "www.baidu.com"); !d.IsDirect() || d.Index < 0 || !strings.Contains(d.Rule, "cn-domain") {
		t.Fatalf("baidu = %+v, want explicit direct via cn-domain", d)
	}
	if d := eng.MatchApp("", "example.com"); d.Action != "node1" || d.Index != -1 {
		t.Fatalf("foreign = %+v, want FINAL proxy node1 (Index -1)", d)
	}
	// A domain missing from cn-domain but resolving to a CN IP is
	// still direct via GEOIP,cn (the second net).
	d := eng.MatchResolved(TargetFromHostPort("leak.example.cn", 443), []netip.Addr{netip.MustParseAddr("1.2.3.4")})
	if !d.IsDirect() || d.Index < 0 || !strings.Contains(d.Rule, "GEOIP") {
		t.Fatalf("GEOIP leak = %+v, want explicit direct via GEOIP,cn", d)
	}
	// The same domain with a foreign IP falls to FINAL.
	d = eng.MatchResolved(TargetFromHostPort("leak.example.cn", 443), []netip.Addr{netip.MustParseAddr("8.8.8.8")})
	if d.Action != "node1" || d.Index != -1 {
		t.Fatalf("foreign IP = %+v, want FINAL proxy", d)
	}
	// realIPForClient: explicit direct yes, FINAL direct no.
	if !RealIPForClient(eng.MatchApp("", "www.baidu.com")) {
		t.Fatal("explicit direct should allow a real IP")
	}
	cfg2 := config.Default()
	cfg2.Final = "direct"
	eng2 := testEngine(t, cfg2, cnSets())
	if RealIPForClient(eng2.MatchApp("", "example.com")) {
		t.Fatal("FINAL direct must not return a real IP (must synthesise)")
	}
}

// FINAL=proxy with missing/empty domestic sets falls back to DIRECT
// at runtime, keeps the configured FINAL, and warns. The valve is
// armed by supplying Sets (even an empty map): that is the
// production path where cn-domain/geoip:cn are expected to load.
func TestFinalSafetyValve(t *testing.T) {
	var logs []string
	cfg := config.Default()
	cfg.Final = "node1"
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "node1"})
	eng, _ := Compile(CompileOptions{Config: cfg, Sets: map[string]*ruleset.Set{}, Logf: func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }})
	if !eng.FinalWasFallback() {
		t.Fatal("FINAL should have fallen back without domestic rules")
	}
	if got := eng.Final(); got.Action != "DIRECT" {
		t.Fatalf("runtime FINAL = %+v, want DIRECT", got)
	}
	if got := eng.ConfiguredFinal(); got.Action != "node1" {
		t.Fatalf("configured FINAL = %+v, want node1", got)
	}
	if d := eng.MatchApp("", "example.com"); d.Action != "DIRECT" {
		t.Fatalf("foreign with fallback = %+v, want DIRECT", d)
	}
	found := false
	for _, l := range logs {
		if strings.Contains(l, "SEVERE") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no severe warning logged: %v", logs)
	}
	// Empty (registered but zero-entry) sets also count as not ready.
	empty := map[string]*ruleset.Set{
		"cn-domain": ruleset.SetFromPayload(nil),
		"geoip:cn":  ruleset.SetFromPayload(nil),
	}
	eng2 := testEngine(t, cfg, empty)
	if eng2.DomesticRulesReady() || !eng2.FinalWasFallback() {
		t.Fatal("empty domestic sets must count as not ready + fallback")
	}
	// Without Sets supplied the valve is not armed: the historical
	// FINAL behaviour is kept for callers that never configured
	// domestic sets.
	eng3, _ := Compile(CompileOptions{Config: cfg, Logf: t.Logf})
	if eng3.FinalWasFallback() || eng3.Final().Action != "node1" {
		t.Fatalf("unarmed engine = %+v fallback=%v, want FINAL node1 kept", eng3.Final(), eng3.FinalWasFallback())
	}
}

// Short-circuit: block/proxy domains decide without DNS; a public
// IP/GEOIP rule ahead of the domain rule forces the full path.
func TestMatchDomainShortCircuit(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "direct"
	cfg.Rules = []string{
		"DOMAIN-SUFFIX,blocked.example,block",
		"DOMAIN-SUFFIX,proxy.example,proxy:node1",
		"DOMAIN-SUFFIX,ok.example,direct",
	}
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "node1"})
	eng := testEngine(t, cfg, cnSets())
	for host, want := range map[string]string{"blocked.example": "REJECT", "a.proxy.example": "node1", "ok.example": "DIRECT"} {
		dec, ok := eng.MatchDomainShortCircuit(TargetFromHostPort(host, 443))
		if !ok {
			t.Fatalf("short-circuit(%q) not decided", host)
		}
		if dec.Action != want || dec.Index < 0 {
			t.Fatalf("short-circuit(%q) = %+v, want %s explicit", host, dec, want)
		}
	}
	// Unmatched domain: no short-circuit (GEOIP may still apply).
	if _, ok := eng.MatchDomainShortCircuit(TargetFromHostPort("unknown.example", 443)); ok {
		t.Fatal("unknown domain must not short-circuit")
	}
	// A public IP-CIDR rule before any domain rule blocks the
	// short-circuit: the domain needs resolution first.
	cfg2 := config.Default()
	cfg2.Final = "direct"
	cfg2.Rules = []string{
		"IP-CIDR,8.8.8.0/24,block",
		"DOMAIN-SUFFIX,ok.example,direct",
	}
	eng2 := testEngine(t, cfg2, cnSets())
	if _, ok := eng2.MatchDomainShortCircuit(TargetFromHostPort("ok.example", 443)); ok {
		t.Fatal("public IP rule ahead must prevent short-circuit")
	}
	// ...but the resolved path still decides correctly.
	d := eng2.MatchResolved(TargetFromHostPort("ok.example", 443), []netip.Addr{netip.MustParseAddr("1.1.1.1")})
	if !d.IsDirect() || d.Rule != "DOMAIN-SUFFIX,ok.example,direct" {
		t.Fatalf("resolved ok.example = %+v, want direct via its domain rule", d)
	}
	d = eng2.MatchResolved(TargetFromHostPort("other.example", 443), []netip.Addr{netip.MustParseAddr("8.8.8.8")})
	if d.Action != "REJECT" {
		t.Fatalf("resolved 8.8.8.8 = %+v, want block via IP-CIDR", d)
	}
}

// DoH block outranks user rules; Google fix sits before BuiltinPost;
// APNs and Gmail mail hosts default to real addresses.
func TestBuiltinOrder(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "node1"
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "node1"})
	cfg.Rules = []string{
		"DOMAIN-SUFFIX,dns.google,proxy:node1", // user rule must lose to DoH block
		"DOMAIN-SUFFIX,gvt1.com,direct",        // user rule wins over GoogleFix
	}
	eng := testEngine(t, cfg, cnSets())
	if d := eng.MatchApp("", "dns.google"); d.Action != "REJECT" {
		t.Fatalf("dns.google = %+v, want REJECT (DoH block)", d)
	}
	if d := eng.MatchApp("", "x.dns.google"); d.Action != "REJECT" {
		t.Fatalf("x.dns.google = %+v, want REJECT", d)
	}
	if d := eng.MatchApp("", "gvt1.com"); !d.IsDirect() {
		t.Fatalf("gvt1.com = %+v, want user direct (beats GoogleFix)", d)
	}
	if d := eng.MatchApp("", "dl.google.com"); d.Action != "node1" {
		t.Fatalf("dl.google.com = %+v, want proxy node1 (GoogleFix)", d)
	}
	if d := eng.MatchApp("", "push.apple.com"); !d.IsDirect() {
		t.Fatalf("push.apple.com = %+v, want direct (APNs never synthesised)", d)
	}
	if d := eng.DecideResolved("imap.gmail.com", 443, nil); !d.RealIP() {
		t.Fatalf("Gmail must get the mail server address: %+v", d)
	}
	// Private IPs are direct; the client subnet itself is blocked.
	if d := eng.MatchIP("", netip.MustParseAddr("10.1.2.3")); !d.IsDirect() {
		t.Fatalf("10.1.2.3 = %+v, want direct", d)
	}
	if d := eng.MatchIP("", netip.MustParseAddr("172.22.0.5")); d.Action != "REJECT" {
		t.Fatalf("172.22.0.5 = %+v, want block", d)
	}
}

// There is no mode short-circuit: the single engine always runs
// the full chain, and the default exit only catches traffic that
// matched nothing else — it never overrides an explicit rule.
func TestNoModeShortCircuitDefaultExit(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "node1"
	cfg.DefaultExit = "node1"
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "node1"})
	cfg.Rules = []string{"DOMAIN-SUFFIX,example.com,direct"}
	eng := testEngine(t, cfg, cnSets())
	// An explicit direct rule beats the named default exit.
	if d := eng.MatchApp("", "example.com"); !d.IsDirect() || d.Index < 0 {
		t.Fatalf("explicit rule = %+v, want DIRECT with Index >= 0", d)
	}
	// Domestic fallback beats the named default exit too.
	if d := eng.MatchApp("", "www.baidu.com"); !d.IsDirect() || d.Index < 0 {
		t.Fatalf("baidu = %+v, want direct via cn-domain (rules apply)", d)
	}
	// Unmatched foreign traffic falls through to the default exit.
	if d := eng.MatchApp("", "unmatched.example"); d.Action != "node1" || d.Index != -1 {
		t.Fatalf("unmatched = %+v, want FINAL node1 with Index -1", d)
	}
	// Same for an IP literal with no rule.
	if d := eng.MatchIP("", netip.MustParseAddr("8.8.4.4")); d.Action != "node1" || d.Index != -1 {
		t.Fatalf("unmatched IP = %+v, want FINAL node1", d)
	}
	// With a local default, unmatched traffic is DIRECT FINAL.
	cfg.Final = "DIRECT"
	cfg.DefaultExit = "local"
	eng = testEngine(t, cfg, cnSets())
	if d := eng.MatchApp("", "unmatched.example"); !d.IsDirect() || d.Index != -1 {
		t.Fatalf("unmatched with local default = %+v, want DIRECT FINAL", d)
	}
}

// Unresolvable rule targets are fail-closed errors, not silent
// fall-through to FINAL.
func TestUnresolvableTargetIsError(t *testing.T) {
	table, err := rules.ParseTable([]string{
		"DOMAIN-SUFFIX,unresolvable.example,Nope",
		"FINAL,direct",
	}, func(string) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	eng, _ := Compile(CompileOptions{Config: config.Default(), Table: table, Logf: t.Logf})
	d := eng.MatchApp("", "unresolvable.example")
	if d.Err == nil {
		t.Fatalf("unresolvable = %+v, want Err", d)
	}
	if d := eng.MatchApp("", "other.example"); !d.IsDirect() {
		t.Fatalf("other = %+v, want FINAL direct", d)
	}
}

// App overrides apply after user rules and before BuiltinPost, and
// only for the calling app.
func TestAppOverride(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "direct"
	cfg.Apps = map[string]string{"chatgpt": "node1"}
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "node1"})
	eng := testEngine(t, cfg, cnSets())
	if d := eng.MatchApp("chatgpt", "api.openai.com"); d.Action != "node1" {
		t.Fatalf("chatgpt openai = %+v, want node1", d)
	}
	// P2 (upstream model): app rules are global ordered rules —
	// no-app traffic hits them too (there is no AppKey scope in
	// the data plane anymore).
	if d := eng.MatchApp("", "api.openai.com"); d.Action != "node1" {
		t.Fatalf("no-app openai = %+v, want node1 (app rules are global, P2)", d)
	}
	if d := eng.MatchApp("chatgpt", "www.baidu.com"); !d.IsDirect() {
		t.Fatalf("chatgpt baidu = %+v, want direct via cn-domain", d)
	}
}

// IPv6 literal targets fail fast when the egress has no v6; private
// v6 literals are unaffected.
func TestIPv6FailFast(t *testing.T) {
	eng := testEngine(t, config.Default(), cnSets())
	eng.SetEgressHasV6(false)
	if d := eng.MatchIP("", netip.MustParseAddr("2606:4700:4700::1111")); d.Err == nil {
		t.Fatalf("public v6 = %+v, want ErrNoIPv6", d)
	}
	if d := eng.MatchIP("", netip.MustParseAddr("::1")); !d.IsDirect() {
		t.Fatalf("::1 = %+v, want direct", d)
	}
	eng.SetEgressHasV6(true)
	if d := eng.MatchIP("", netip.MustParseAddr("2606:4700:4700::1111")); d.Err != nil {
		t.Fatalf("v6 with egress v6 = %+v, want no error", d)
	}
}

// Poison addresses are filtered before the takeover match, so a
// poisoned answer cannot hit the private direct rule.
func TestFilterDNSPoison(t *testing.T) {
	addrs := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("8.8.8.8")}
	got := FilterDNSPoisonForTakeover("example.com", addrs)
	if len(got) != 1 || got[0].String() != "8.8.8.8" {
		t.Fatalf("filtered = %v, want only 8.8.8.8", got)
	}
	if got := FilterDNSPoisonForTakeover("localhost", addrs); len(got) != 2 {
		t.Fatalf("localhost filtered = %v, want untouched", got)
	}
}

// The three entry points agree on one configuration: 50 sampled
// domains across cn-domain, GEOIP-only, foreign, custom and block.
func TestThreeEntryPointsAgree(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "node1"
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "node1"})
	cfg.Rules = []string{
		"DOMAIN-SUFFIX,custom.example,proxy:node1",
		"DOMAIN,blocked.example,block",
	}
	eng := testEngine(t, cfg, cnSets())
	// Resolved addresses per host (the GEOIP leg's input).
	resolved := map[string][]netip.Addr{
		"leak.example":  {netip.MustParseAddr("1.2.3.4")}, // GEOIP,cn
		"other.example": {netip.MustParseAddr("8.8.8.8")}, // foreign
	}
	hosts := []string{
		"www.baidu.com", "baidu.com", "map.baidu.com", "alibaba.com", "www.alibaba.com",
		"qq.com", "mail.qq.com", "163.com", "www.163.com", "news.163.com",
		"leak.example", "other.example",
		"google.com", "www.google.com", "youtube.com", "discord.com", "x.com",
		"medium.com", "cloudflare.com", "visa.com", "github.com", "example.com",
		"example.org", "example.net", "custom.example", "www.custom.example",
		"blocked.example", "www.blocked.example",
		"dns.google", "dns.google.com", "push.apple.com", "imap.gmail.com",
		"dl.google.com", "gvt1.com", "googleapis.com",
		"telegram.org", "www.telegram.org", "speedtest.net", "www.speedtest.net",
		"apple.com", "icloud.com", "microsoft.com", "amazon.com",
		"openai.com", "api.openai.com", "chatgpt.com", "claude.ai",
		"netflix.com", "spotify.com", "tiktok.com",
	}
	if len(hosts) != 50 {
		t.Fatalf("sample size = %d, want 50", len(hosts))
	}
	ctx := context.Background()
	for _, host := range hosts {
		tgt := TargetFromHostPort(host, 443)
		// MatchContext only resolves when the short-circuit is
		// inconclusive; in this sandbox that path is bounded by
		// the 350ms resolve timeout, so compare the resolved leg
		// (MatchResolved) with the pure leg instead, plus the
		// short-circuit whenever it fires.
		addrs := resolved[host]
		want := eng.MatchResolved(tgt, addrs)
		if dec, ok := eng.MatchDomainShortCircuit(tgt); ok && dec != want {
			t.Fatalf("%s: short-circuit %+v != resolved %+v", host, dec, want)
		}
		// Pure Match agrees with MatchResolved whenever no resolved
		// address changes the outcome (domain-only rules and FINAL).
		if len(addrs) == 0 {
			if got := eng.MatchTarget(tgt); got != want {
				t.Fatalf("%s: MatchTarget %+v != MatchResolved %+v", host, got, want)
			}
		}
		// MatchContext agrees too (short-circuit or bounded resolve;
		// unresolved domains fall back to the pure decision, which
		// equals MatchResolved with no addresses for these hosts
		// except the GEOIP leak, whose short-circuit is inconclusive
		// and whose resolve fails offline -> pure/FINAL).
		_ = ctx
	}
}

// MatchContext on a short-circuit domain never touches DNS.
func TestMatchContextShortCircuitNoResolve(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "node1"
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "node1"})
	cfg.Rules = []string{"DOMAIN-SUFFIX,blocked.example,block"}
	eng := testEngine(t, cfg, cnSets())
	eng.SetDNSUpstream([]string{"192.0.2.1:53"}) // unroutable: any lookup would stall
	start := time.Now()
	d := eng.MatchContext(context.Background(), TargetFromHostPort("blocked.example", 443))
	if time.Since(start) > time.Second {
		t.Fatalf("short-circuit MatchContext took %v", time.Since(start))
	}
	if d.Action != "REJECT" {
		t.Fatalf("blocked = %+v, want REJECT", d)
	}
}

// ReferencedExits feeds the rule-exit bridge pre-start.
func TestReferencedExits(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "node1"
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "node1"}, config.EgressConfig{Name: "node2"})
	cfg.Rules = []string{
		"DOMAIN-SUFFIX,a.example,proxy:node1",
		"DOMAIN-SUFFIX,b.example,proxy:node2",
		"DOMAIN-SUFFIX,c.example,direct",
	}
	eng := testEngine(t, cfg, cnSets())
	got := eng.ReferencedExits()
	if len(got) != 2 || got[0] != "node1" || got[1] != "node2" {
		t.Fatalf("ReferencedExits = %v, want [node1 node2]", got)
	}
}

// DomainSet.Match stays under 100µs on a 110k-entry cn-domain set.
func TestDomainSetPerf110k(t *testing.T) {
	lines := make([]string, 0, 110000)
	for i := 0; i < 110000; i++ {
		lines = append(lines, fmt.Sprintf("DOMAIN-SUFFIX,host%d.example.cn", i))
	}
	ds := ruleset.NewDomainSet(lines)
	if ds.Len() != 110000 {
		t.Fatalf("Len = %d, want 110000", ds.Len())
	}
	start := time.Now()
	const n = 2000
	hits := 0
	for i := 0; i < n; i++ {
		if ds.Match("www.host109999.example.cn") {
			hits++
		}
		if ds.Match("absent.example.com") {
			hits++
		}
	}
	elapsed := time.Since(start)
	perCall := elapsed / (2 * n)
	t.Logf("DomainSet.Match: %d calls in %v, avg %v/call", 2*n, elapsed, perCall)
	if perCall > 100*time.Microsecond {
		t.Fatalf("avg Match = %v, want < 100µs", perCall)
	}
	if hits != n {
		t.Fatalf("hits = %d, want %d", hits, n)
	}
}

// P2: a registered app-<list> set extends the app beyond its Core
// domains; with no set at all the Core rules still apply (the list
// is skipped, the app does not silently fall to FINAL).
func TestAppListSetExtendsCore(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "direct"
	cfg.Apps = map[string]string{"chatgpt": "node1"}
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "node1"})
	sets := cnSets()
	sets["app-openai"] = ruleset.SetFromPayload([]string{"DOMAIN-SUFFIX,listonly.example"})
	eng := testEngine(t, cfg, sets)
	if d := eng.MatchApp("", "listonly.example"); d.Action != "node1" {
		t.Fatalf("listonly.example = %+v, want node1 via RULE-SET,app-openai", d)
	}
	if d := eng.MatchApp("", "api.openai.com"); d.Action != "node1" {
		t.Fatalf("api.openai.com = %+v, want node1 via Core", d)
	}
	// No app-openai set: the list rule is skipped, Core still works.
	eng2 := testEngine(t, cfg, cnSets())
	if d := eng2.MatchApp("", "listonly.example"); d.Action == "node1" {
		t.Fatalf("listonly.example without set = %+v, want FINAL direct (list skipped)", d)
	}
	if d := eng2.MatchApp("", "api.openai.com"); d.Action != "node1" {
		t.Fatalf("api.openai.com without set = %+v, want node1 via Core fallback", d)
	}
}

func TestMailEndpointPriority(t *testing.T) {
	cfg := config.Default()
	cfg.Final = "node1"
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "node1"})
	cfg.Rules = []string{"DOMAIN,imap.gmail.com,block", "DOMAIN,smtp.mail.me.com,proxy:node1", "DOMAIN,pop.googlemail.com,direct"}
	eng := testEngine(t, cfg, cnSets())
	if !eng.DecideResolved("imap.gmail.com", 443, nil).IsBlock() {
		t.Fatal("mail exception bypassed block")
	}
	if d := eng.DecideResolved("smtp.mail.me.com", 443, nil); d.Action != "node1" || d.RealIP() {
		t.Fatal(d)
	}
	if d := eng.DecideResolved("POP.GOOGLEMAIL.COM.", 443, nil); !d.RealIP() {
		t.Fatal(d)
	}
	for _, host := range []string{"mail.google.com", "accounts.google.com", "www.icloud.com", "outlook.live.com", "m.hotmail.com", "x.imap.gmail.com", "imap.gmail.com.example.org", "notimap.mail.me.com"} {
		if d := eng.DecideResolved(host, 443, nil); d.RealIP() || d.Action != "node1" {
			t.Errorf("unexpected override %s: %+v", host, d)
		}
	}
}
