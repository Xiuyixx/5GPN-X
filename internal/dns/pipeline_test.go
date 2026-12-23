package dns

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

// fakeDecider stands in for *policy.Engine here: this package
// cannot import internal/policy in tests either (policy -> rules
// -> dns cycles). The real engine's decisions are covered by
// internal/policy's tests (50-domain three-way consistency,
// BuiltinPost, safety valve); these tests pin the ServeDNS plumbing
// for each decision kind.
//
// ShortCircuit mirrors the engine: explicit domain hits short-
// circuit (no upstream query); unmatched domains (example.com,
// geo.example, empty.example) need resolution first.
type fakeDecider struct{}

func (fakeDecider) Decide(_ context.Context, host string, _ int) Decision {
	switch {
	case host == "dns.google" || strings.HasSuffix(host, ".dns.google") || host == "dns.google.com":
		return Decision{Action: "REJECT", Index: 2, Rule: "DOMAIN-SUFFIX,dns.google,block"}
	case host == "google.com" || strings.HasSuffix(host, ".google.com"):
		return Decision{Action: "node1", Index: 10, Rule: "DOMAIN-SUFFIX,google.com,proxy:node1"}
	case host == "baidu.com" || strings.HasSuffix(host, ".baidu.com") || strings.HasSuffix(host, ".cn"):
		return Decision{Action: "DIRECT", Index: 20, Rule: "RULE-SET,cn-domain,direct"}
	case host == "direct.example.com":
		return Decision{Action: "DIRECT", Index: 3, Rule: "DOMAIN-SUFFIX,direct.example.com,direct"}
	case host == "proxy.example.com":
		return Decision{Action: "node1", Index: 4, Rule: "DOMAIN-SUFFIX,proxy.example.com,proxy:node1"}
	case host == "block.example.com":
		return Decision{Action: "REJECT", Index: 5, Rule: "DOMAIN-SUFFIX,block.example.com,block"}
	case host == "push.apple.com" || strings.HasSuffix(host, ".push.apple.com"):
		return Decision{Action: "DIRECT", Index: 0, Rule: "DOMAIN-SUFFIX,push.apple.com,direct"}
	case strings.HasSuffix(host, "gmail.com") || strings.HasSuffix(host, "googlemail.com"):
		return Decision{Action: "DIRECT", Index: 1, Rule: "DOMAIN-SUFFIX,imap.gmail.com,direct"}
	default:
		return Decision{Action: "node1", Index: -1, Rule: "FINAL"}
	}
}

func (fakeDecider) ShortCircuit(host string, _ int) (Decision, bool) {
	switch {
	case host == "geo.example" || host == "empty.example" || host == "example.com":
		// Unmatched: needs resolution (GEOIP second net / FINAL).
		return Decision{}, false
	default:
		return fakeDecider{}.Decide(context.Background(), host, 443), true
	}
}

func (fakeDecider) DecideResolved(host string, _ int, addrs []netip.Addr) Decision {
	if host == "geo.example" {
		for _, a := range addrs {
			if a.String() == "203.0.113.99" {
				return Decision{Action: "DIRECT", Index: 21, Rule: "GEOIP,cn,direct"}
			}
		}
	}
	return Decision{Action: "node1", Index: -1, Rule: "FINAL"}
}

func testEngine(t *testing.T) Decider {
	t.Helper()
	return fakeDecider{}
}

func testPipeline(t *testing.T, ex Exchanger) *Pipeline {
	t.Helper()
	p, err := NewPipeline(Config{GatewayIP: "203.0.113.10", Engine: testEngine(t)}, ex)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// testExchanger answers per-qname: geo.example resolves to the
// fake "CN" address 203.0.113.99, everything else to 93.184.216.34.
func testExchanger() *fakeExchanger {
	return &fakeExchanger{handle: func(req *mdns.Msg, network, addr string) (*mdns.Msg, error) {
		ip := "93.184.216.34"
		if len(req.Question) > 0 && req.Question[0].Name == "geo.example." {
			ip = "203.0.113.99"
		}
		return fakeAResponse(req, ip, 60), nil
	}}
}

// One engine, one decision, whatever the client source: the old
// private/public two-track Decide is gone (P1). A queries are
// decided by the engine; non-A types go straight upstream.
func TestPipelineDecide(t *testing.T) {
	// Decisions are exercised end-to-end through ServeDNS below
	// (TestPipelineServeDNS); here pin the decider mapping directly.
	eng := testEngine(t)
	want := map[string]string{
		"google.com": "node1", "www.google.com": "node1",
		"baidu.com": "DIRECT", "map.baidu.com": "DIRECT",
		"example.com": "node1", "push.apple.com": "DIRECT",
		"imap.gmail.com": "DIRECT", "direct.example.com": "DIRECT",
		"proxy.example.com": "node1", "block.example.com": "REJECT",
	}
	for host, wantAction := range want {
		if d := eng.Decide(context.Background(), host, 443); d.Action != wantAction {
			t.Fatalf("engine.Decide(%q) = %+v, want action %s", host, d, wantAction)
		}
	}
	if d := eng.Decide(context.Background(), "www.baidu.com", 443); !d.RealIP() {
		t.Fatalf("baidu decision %+v should allow a real IP", d)
	}
	if d := eng.Decide(context.Background(), "example.com", 443); d.RealIP() {
		t.Fatalf("FINAL proxy decision %+v must not allow a real IP", d)
	}
	// Short-circuit: explicit hits answer without resolution;
	// unmatched domains need it.
	if _, ok := eng.ShortCircuit("google.com", 443); !ok {
		t.Fatal("google.com must short-circuit (proxy hit)")
	}
	if _, ok := eng.ShortCircuit("example.com", 443); ok {
		t.Fatal("example.com must not short-circuit (unmatched, needs GEOIP)")
	}
	if _, ok := eng.ShortCircuit("geo.example", 443); ok {
		t.Fatal("geo.example must not short-circuit")
	}
	// DecideResolved: the GEOIP second net.
	if d := eng.DecideResolved("geo.example", 443, []netip.Addr{netip.MustParseAddr("203.0.113.99")}); !d.RealIP() {
		t.Fatalf("geo.example with a CN address = %+v, want a real IP", d)
	}
	if d := eng.DecideResolved("geo.example", 443, []netip.Addr{netip.MustParseAddr("93.184.216.34")}); d.RealIP() {
		t.Fatalf("geo.example with a foreign address = %+v, must not allow a real IP", d)
	}
}

// testResponseWriter captures what the pipeline writes.
type testResponseWriter struct {
	remote net.Addr
	msgs   []*mdns.Msg
}

func (w *testResponseWriter) LocalAddr() net.Addr         { return &net.TCPAddr{IP: net.ParseIP("127.0.0.1")} }
func (w *testResponseWriter) RemoteAddr() net.Addr        { return w.remote }
func (w *testResponseWriter) WriteMsg(m *mdns.Msg) error  { w.msgs = append(w.msgs, m); return nil }
func (w *testResponseWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *testResponseWriter) Close() error                { return nil }
func (w *testResponseWriter) TsigStatus() error           { return nil }
func (w *testResponseWriter) TsigTimersOnly(bool)         {}
func (w *testResponseWriter) Hijack()                     {}

func serve(t *testing.T, p *Pipeline, qname string, qtype uint16, clientIP string) *mdns.Msg {
	t.Helper()
	req := new(mdns.Msg)
	req.SetQuestion(mdns.Fqdn(qname), qtype)
	w := &testResponseWriter{remote: &net.TCPAddr{IP: net.ParseIP(clientIP)}}
	p.ServeDNS(w, req)
	if len(w.msgs) != 1 {
		t.Fatalf("ServeDNS wrote %d messages, want 1", len(w.msgs))
	}
	return w.msgs[0]
}

func TestPipelineServeDNS(t *testing.T) {
	ex := testExchanger()
	p := testPipeline(t, ex)

	// Unmatched A from a client: synthesised with the gateway IP,
	// TTL 60, Authoritative. Resolution happens first (GEOIP
	// second net), so both domestic upstreams are raced, with ECS.
	resp := serve(t, p, "example.com", mdns.TypeA, "172.22.1.5")
	if len(resp.Answer) != 1 {
		t.Fatalf("synthesized answer = %d RRs, want 1", len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*mdns.A)
	if !ok || a.A.String() != "203.0.113.10" {
		t.Fatalf("synthesized A = %v, want 203.0.113.10", resp.Answer[0])
	}
	if a.Hdr.Ttl != 60 || !resp.Authoritative {
		t.Fatalf("synthesized record TTL=%d authoritative=%v, want 60/true", a.Hdr.Ttl, resp.Authoritative)
	}
	calls := waitForCalls(t, ex, 2)
	for _, c := range calls {
		if !c.hasECS || c.ecsIP != "139.226.48.1" {
			t.Fatalf("upstream call %+v must carry ECS 139.226.48.1", c)
		}
		if c.network != "udp" {
			t.Fatalf("upstream call %+v must be UDP", c)
		}
	}
	seen := map[string]bool{}
	for _, c := range calls {
		seen[c.addr] = true
	}
	for _, want := range []string{"223.5.5.5:53", "119.29.29.29:53"} {
		if !seen[want] {
			t.Fatalf("upstream calls = %+v, want a race to %s", calls, want)
		}
	}
	if seen["22.22.22.22:53"] {
		t.Fatal("22.22.22.22 must not be queried: it is not a public DNS")
	}

	// Short-circuit proxy hit: synthesised with NO upstream query.
	before := len(ex.Calls())
	resp = serve(t, p, "google.com", mdns.TypeA, "172.22.1.5")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "203.0.113.10" {
		t.Fatalf("google.com A = %v, want synthesized 203.0.113.10", resp.Answer[0])
	}
	if len(ex.Calls()) != before {
		t.Fatalf("short-circuit proxy must not query upstreams, got %d new calls", len(ex.Calls())-before)
	}

	// Short-circuit block: NXDOMAIN, no upstream query.
	before = len(ex.Calls())
	resp = serve(t, p, "dns.google", mdns.TypeA, "172.22.1.5")
	if resp.Rcode != mdns.RcodeNameError || len(resp.Answer) != 0 {
		t.Fatalf("dns.google = rcode %d answers %d, want NXDOMAIN/0", resp.Rcode, len(resp.Answer))
	}
	if len(ex.Calls()) != before {
		t.Fatalf("short-circuit block must not query upstreams, got %d new calls", len(ex.Calls())-before)
	}

	// AAAA / HTTPS / SVCB: NODATA, no upstream query.
	for _, qt := range []uint16{mdns.TypeAAAA, mdns.TypeHTTPS, mdns.TypeSVCB} {
		before = len(ex.Calls())
		resp = serve(t, p, "example.com", qt, "172.22.1.5")
		if resp.Rcode != mdns.RcodeSuccess || len(resp.Answer) != 0 || !resp.Authoritative {
			t.Fatalf("qtype %d = rcode %d answers %d authoritative %v, want empty NOERROR + authoritative", qt, resp.Rcode, len(resp.Answer), resp.Authoritative)
		}
		if len(ex.Calls()) != before {
			t.Fatalf("qtype %d must not query upstreams", qt)
		}
	}

	// Explicit direct: the real upstream IP, not the gateway IP.
	resp = serve(t, p, "baidu.com", mdns.TypeA, "172.22.1.5")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "93.184.216.34" {
		t.Fatalf("baidu.com A = %v, want real 93.184.216.34", resp.Answer[0])
	}

	// GEOIP second net: not in cn-domain, but resolves to a CN
	// address, so the real IP is returned.
	resp = serve(t, p, "geo.example", mdns.TypeA, "172.22.1.5")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "203.0.113.99" {
		t.Fatalf("geo.example A = %v, want real 203.0.113.99 (GEOIP,cn)", resp.Answer[0])
	}

	// Non-client (public) sources on DoT get the same
	// per-decision answers as clients (5gpn-next realIPForClient):
	// an unmatched domain (FINAL) is synthesised to the gateway
	// IP — no PublicGatewayIP is set here, so it falls back to
	// GatewayIP — an MX (no policy decision) is REFUSED, but AAAA
	// is NODATA as for clients.
	resp = serve(t, p, "example.com", mdns.TypeA, "8.8.8.8")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "203.0.113.10" {
		t.Fatalf("public A = %v, want synthesised 203.0.113.10 (FINAL, no longer REFUSED)", resp.Answer)
	}
	resp = serve(t, p, "example.com", mdns.TypeAAAA, "8.8.8.8")
	if resp.Rcode != mdns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("public AAAA = rcode %d answers %d, want empty NOERROR (NODATA)", resp.Rcode, len(resp.Answer))
	}
	resp = serve(t, p, "example.com", mdns.TypeMX, "8.8.8.8")
	if resp.Rcode != mdns.RcodeRefused {
		t.Fatalf("public MX = rcode %d, want REFUSED (no policy decision)", resp.Rcode)
	}

	// A non-A query from a client goes straight upstream, no policy.
	resp = serve(t, p, "example.com", mdns.TypeMX, "172.22.1.5")
	if len(resp.Answer) != 1 {
		t.Fatalf("MX answer = %d RRs, want 1", len(resp.Answer))
	}
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "93.184.216.34" {
		t.Fatalf("MX A = %v, want 93.184.216.34", resp.Answer[0])
	}
}

// waitForCalls polls the fake exchanger until at least n calls have
// been recorded (the race legs run concurrently), or fails the test
// on timeout.
func waitForCalls(t *testing.T, ex *fakeExchanger, n int) []fakeCall {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if calls := ex.Calls(); len(calls) >= n {
			return calls
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("fake exchanger recorded %d calls, want at least %d", len(ex.Calls()), n)
	return nil
}

func TestPipelineCacheServesWithoutUpstream(t *testing.T) {
	var calls atomic.Int32
	ex := &fakeExchanger{handle: func(req *mdns.Msg, network, addr string) (*mdns.Msg, error) {
		calls.Add(1)
		return fakeAResponse(req, "93.184.216.34", 300), nil
	}}
	p := testPipeline(t, ex)
	serve(t, p, "example.com", mdns.TypeMX, "172.22.1.5")
	// Both race upstreams answer concurrently; wait for both to
	// land before snapshotting, or the cache assertion below reads
	// a drifting counter.
	waitForCalls(t, ex, 2)
	afterFirst := calls.Load()
	serve(t, p, "example.com", mdns.TypeMX, "172.22.1.5")
	if calls.Load() != afterFirst {
		t.Fatalf("upstream calls = %d after second query, want %d (cache hit)", calls.Load(), afterFirst)
	}
	// A different name is a different cache key.
	serve(t, p, "other.example", mdns.TypeMX, "172.22.1.5")
	waitForCalls(t, ex, 4)
	if calls.Load() == afterFirst {
		t.Fatalf("upstream calls = %d, want more after another MX query", calls.Load())
	}
}

// Concurrent identical queries collapse onto one upstream race
// (singleflight): 8 goroutines share a single flight, so at most
// one race's worth of upstream exchanges completes — never 8
// races. (The losing leg of the race is cancelled as soon as the
// winner answers, so the completed count is 1 or 2.)
func TestPipelineSingleflight(t *testing.T) {
	var calls atomic.Int32
	ex := &fakeExchanger{
		delays: map[string]time.Duration{"223.5.5.5:53": 80 * time.Millisecond, "119.29.29.29:53": 80 * time.Millisecond},
		handle: func(req *mdns.Msg, network, addr string) (*mdns.Msg, error) {
			calls.Add(1)
			return fakeAResponse(req, "93.184.216.34", 60), nil
		},
	}
	p := testPipeline(t, ex)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp := serve(t, p, "example.com", mdns.TypeMX, "172.22.1.5")
			if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "93.184.216.34" {
				t.Errorf("shared query answer = %v, want 93.184.216.34", resp.Answer)
			}
		}()
	}
	wg.Wait()
	time.Sleep(100 * time.Millisecond) // let the cancelled loser settle
	if n := calls.Load(); n < 1 || n > 2 {
		t.Fatalf("upstream calls = %d, want 1-2 (one shared race, not 8)", n)
	}
}

// An empty NOERROR answer is not usable, not cached, and not passed
// through: the race tries the other upstream, and when every
// upstream answers empty the query fails (SERVFAIL) instead of
// handing the phone an empty answer.
func TestPipelineEmptyUpstreamAnswerFails(t *testing.T) {
	ex := &fakeExchanger{handle: func(req *mdns.Msg, network, addr string) (*mdns.Msg, error) {
		resp := new(mdns.Msg)
		resp.SetReply(req)
		return resp, nil
	}}
	p := testPipeline(t, ex)

	// push.apple.com is an explicit direct hit: no real answer
	// means SERVFAIL (the old code passed the empty NOERROR
	// through verbatim and cached it for 60s + lazy 300s).
	resp := serve(t, p, "push.apple.com", mdns.TypeA, "172.22.1.5")
	if resp.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("push.apple.com rcode = %d, want SERVFAIL (empty upstream answer)", resp.Rcode)
	}
	// Not cached: the retry queries the upstreams again.
	before := len(ex.Calls())
	serve(t, p, "push.apple.com", mdns.TypeA, "172.22.1.5")
	if len(ex.Calls()) == before {
		t.Fatal("empty answer must not be cached: the retry made no upstream calls")
	}
}

// One upstream empty, the other good: the good answer wins.
func TestPipelineEmptyAnswerSkippedForGoodUpstream(t *testing.T) {
	ex := &fakeExchanger{handle: func(req *mdns.Msg, network, addr string) (*mdns.Msg, error) {
		if addr == "223.5.5.5:53" {
			resp := new(mdns.Msg)
			resp.SetReply(req)
			return resp, nil
		}
		return fakeAResponse(req, "93.184.216.34", 60), nil
	}}
	p := testPipeline(t, ex)
	resp := serve(t, p, "baidu.com", mdns.TypeA, "172.22.1.5")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "93.184.216.34" {
		t.Fatalf("baidu.com A = %v, want the good upstream's 93.184.216.34", resp.Answer[0])
	}
}

// answerAddrsForPolicy drops GFW-poisoned 0.0.0.0 / 127.0.0.0/8
// addresses so they cannot hit the private-network direct rule;
// localhost is exempt.
// P15: a private IP in an upstream answer is poison, not a real
// IP — it must not reach DecideResolved (and so must not hit the
// private-network direct rule and be handed to the phone).
func TestAnswerAddrsForPolicyDropsPrivate(t *testing.T) {
	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	resp := new(mdns.Msg)
	resp.SetReply(req)
	resp.Answer = []mdns.RR{
		&mdns.A{Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.ParseIP("10.1.2.3")},
		&mdns.A{Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.34")},
		&mdns.A{Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.ParseIP("169.254.1.2")},
	}
	addrs := answerAddrsForPolicy("example.com", resp)
	if len(addrs) != 1 || addrs[0].String() != "93.184.216.34" {
		t.Fatalf("answerAddrsForPolicy = %v, want only the public 93.184.216.34", addrs)
	}
}

// D7-08: an unset public_gateway_ip falls back to GatewayIP and
// says so explicitly on the status surface.
func TestPublicGatewayIPFallbackFlag(t *testing.T) {
	p := testPipeline(t, testExchanger())
	if p.PublicGatewayIPFallback() != true {
		t.Fatal("PublicGatewayIPFallback must be true when public_gateway_ip is unset")
	}
	if p.PublicGatewayIP().String() != "203.0.113.10" {
		t.Fatalf("PublicGatewayIP = %s, want fallback GatewayIP 203.0.113.10", p.PublicGatewayIP())
	}
	p2, err := NewPipeline(Config{GatewayIP: "203.0.113.10", PublicGatewayIP: "198.51.100.9", Engine: testEngine(t)}, testExchanger())
	if err != nil {
		t.Fatal(err)
	}
	if p2.PublicGatewayIPFallback() {
		t.Fatal("PublicGatewayIPFallback must be false when public_gateway_ip is set")
	}
	if p2.PublicGatewayIP().String() != "198.51.100.9" {
		t.Fatalf("PublicGatewayIP = %s, want 198.51.100.9", p2.PublicGatewayIP())
	}
}

func TestAnswerAddrsForPolicy(t *testing.T) {
	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	resp := new(mdns.Msg)
	resp.SetReply(req)
	resp.Answer = []mdns.RR{
		&mdns.A{Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.ParseIP("0.0.0.0")},
		&mdns.A{Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.ParseIP("127.0.0.1")},
		&mdns.A{Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.34")},
	}
	addrs := answerAddrsForPolicy("example.com", resp)
	if len(addrs) != 1 || addrs[0].String() != "93.184.216.34" {
		t.Fatalf("filtered addrs = %v, want only 93.184.216.34", addrs)
	}
	addrs = answerAddrsForPolicy("localhost", resp)
	if len(addrs) != 3 {
		t.Fatalf("localhost addrs = %v, want all 3 (exempt)", addrs)
	}
}

// The plaintext pipeline (:5353, loopback diagnostics) always
// returns the real upstream answer, never synthesises, and has no
// client gate — any source works.
func TestPipelinePlaintext(t *testing.T) {
	ex := testExchanger()
	dot := testPipeline(t, ex)
	plain := dot.clonePlaintext()
	resp := serve(t, plain, "example.com", mdns.TypeA, "8.8.8.8")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "93.184.216.34" {
		t.Fatalf("plaintext example.com A = %v, want real 93.184.216.34 (never synthesised)", resp.Answer[0])
	}
	resp = serve(t, plain, "example.com", mdns.TypeAAAA, "8.8.8.8")
	if resp.Rcode != mdns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("plaintext AAAA = rcode %d answers %d, want empty NOERROR", resp.Rcode, len(resp.Answer))
	}
}

func TestLookupIsolatesLiveUpstreamsAndCounts(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	ex := &fakeExchanger{handle: func(req *mdns.Msg, network, addr string) (*mdns.Msg, error) {
		if addr == "192.0.2.1:53" {
			close(started)
			<-release
			return fakeAResponse(req, "192.0.2.10", 60), nil
		}
		return fakeAResponse(req, "192.0.2.20", 60), nil
	}}
	var snapshots atomic.Int32
	p := testPipeline(t, ex)
	p.cfg.UpstreamFunc = func() []string {
		if snapshots.Add(1) == 1 {
			return []string{"192.0.2.1"}
		}
		return []string{"192.0.2.2"}
	}
	var server Server
	if h, m := server.CacheCounts(); h != 0 || m != 0 {
		t.Fatal("nonzero counters before Listen")
	}
	server.pipeline = p
	plain := p.clonePlaintext()
	lookup := func(p *Pipeline, name string, id uint16) string {
		req := new(mdns.Msg).SetQuestion(name, mdns.TypeA)
		req.Id = id
		resp, err := p.lookup(req, name, true)
		if err != nil || resp == nil || resp.Id != id || resp.Question[0].Name != name {
			return "bad reply"
		}
		ip := answerSummary(resp)
		resp.Answer[0].(*mdns.A).A = nil
		return ip
	}
	old, fresh := make(chan string, 1), make(chan string, 1)
	go func() { old <- lookup(p, "example.com.", 1) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first lookup did not use initial snapshot")
	}
	go func() { fresh <- lookup(plain, "example.com.", 2) }()
	select {
	case ip := <-fresh:
		if ip != "192.0.2.20" {
			t.Fatalf("new answer: %s", ip)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("new query joined old flight")
	}
	unblock()
	if ip := <-old; ip != "192.0.2.10" {
		t.Fatalf("old answer: %s", ip)
	}
	if ip := lookup(p, "EXAMPLE.com.", 3); ip != "192.0.2.20" {
		t.Fatalf("late reply contaminated new cache: %s", ip)
	}
	if h, m := server.CacheCounts(); h != 1 || m != 2 || snapshots.Load() != 3 || len(ex.Calls()) != 2 {
		t.Fatalf("hits=%d misses=%d snapshots=%d calls=%v", h, m, snapshots.Load(), ex.Calls())
	}
}
