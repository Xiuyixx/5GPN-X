package dns

import (
	"errors"
	"net"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// The upstream race: all configured upstreams are queried
// concurrently over UDP with ECS, first usable answer wins.
func TestUpstreamRaceFirstUsableWins(t *testing.T) {
	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	ex := &fakeExchanger{
		delays: map[string]time.Duration{"119.29.29.29:53": 200 * time.Millisecond},
		handle: func(req *mdns.Msg, network, addr string) (*mdns.Msg, error) {
			if addr == "119.29.29.29:53" {
				return fakeAResponse(req, "119.29.29.29", 60), nil
			}
			return fakeAResponse(req, "223.5.5.5", 60), nil
		},
	}
	p := testPipeline(t, ex)
	resp, err := p.query(req, true)
	if err != nil {
		t.Fatal(err)
	}
	if a := resp.Answer[0].(*mdns.A); a.A.String() != "223.5.5.5" {
		t.Fatalf("race winner = %v, want the fast upstream 223.5.5.5", a.A)
	}
	// All failing: the error surfaces.
	exErr := &fakeExchanger{handle: func(req *mdns.Msg, network, addr string) (*mdns.Msg, error) {
		return nil, errors.New("boom")
	}}
	pErr := testPipeline(t, exErr)
	if _, err := pErr.query(req, true); err == nil {
		t.Fatal("all-failing race must return an error")
	}
}

// An empty NOERROR answer is skipped: the race waits for the other
// upstream instead of returning it.
func TestUpstreamRaceSkipsEmptyAnswer(t *testing.T) {
	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	ex := &fakeExchanger{handle: func(req *mdns.Msg, network, addr string) (*mdns.Msg, error) {
		if addr == "223.5.5.5:53" {
			resp := new(mdns.Msg)
			resp.SetReply(req)
			return resp, nil
		}
		return fakeAResponse(req, "119.29.29.29", 60), nil
	}}
	p := testPipeline(t, ex)
	resp, err := p.query(req, true)
	if err != nil {
		t.Fatal(err)
	}
	if a := resp.Answer[0].(*mdns.A); a.A.String() != "119.29.29.29" {
		t.Fatalf("race winner = %v, want the good upstream 119.29.29.29", a.A)
	}
	// Every upstream empty: the race fails (never an empty answer).
	exEmpty := &fakeExchanger{handle: func(req *mdns.Msg, network, addr string) (*mdns.Msg, error) {
		resp := new(mdns.Msg)
		resp.SetReply(req)
		return resp, nil
	}}
	pEmpty := testPipeline(t, exEmpty)
	if _, err := pEmpty.query(req, true); err == nil {
		t.Fatal("all-empty race must return an error")
	}
	// ...but for non-A queries an empty NODATA answer is legitimate.
	if _, err := pEmpty.query(req, false); err != nil {
		t.Fatalf("non-A empty answer must be usable, got %v", err)
	}
}

// B2 reproduction: REFUSED / SERVFAIL from an upstream must NOT be
// usable — the race must wait for another upstream instead of
// handing the client a refusal.
func TestUsableAnswerErrorRcodesNotUsable(t *testing.T) {
	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	for _, rcode := range []int{mdns.RcodeRefused, mdns.RcodeServerFailure} {
		resp := new(mdns.Msg)
		resp.SetRcode(req, rcode)
		if usableAnswer(resp) {
			t.Fatalf("rcode %d must not be usable", rcode)
		}
	}
	// NXDOMAIN stays usable (definitive: the name does not exist),
	// and a NOERROR answer with records stays usable.
	nx := new(mdns.Msg)
	nx.SetRcode(req, mdns.RcodeNameError)
	if !usableAnswer(nx) {
		t.Fatal("NXDOMAIN must be usable")
	}
	if !usableAnswer(fakeAResponse(req, "1.2.3.4", 60)) {
		t.Fatal("an answer with records must be usable")
	}
}

// B2 reproduction: a fast REFUSED from one upstream must not win the
// race — the good answer from the other upstream must be returned.
func TestUpstreamRaceSkipsRefused(t *testing.T) {
	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	ex := &fakeExchanger{
		delays: map[string]time.Duration{"119.29.29.29:53": 200 * time.Millisecond},
		handle: func(req *mdns.Msg, network, addr string) (*mdns.Msg, error) {
			if addr == "223.5.5.5:53" {
				resp := new(mdns.Msg)
				resp.SetRcode(req, mdns.RcodeRefused)
				return resp, nil
			}
			return fakeAResponse(req, "119.29.29.29", 60), nil
		},
	}
	p := testPipeline(t, ex)
	resp, err := p.query(req, true)
	if err != nil {
		t.Fatalf("race with one REFUSED upstream must still succeed, got %v", err)
	}
	if a := resp.Answer[0].(*mdns.A); a.A.String() != "119.29.29.29" {
		t.Fatalf("race winner = %v, want the good upstream 119.29.29.29, never REFUSED", a.A)
	}
	// Every upstream REFUSED: the race fails (SERVFAIL upstream),
	// it must never return a REFUSED response as if it were an answer.
	exAll := &fakeExchanger{handle: func(req *mdns.Msg, network, addr string) (*mdns.Msg, error) {
		resp := new(mdns.Msg)
		resp.SetRcode(req, mdns.RcodeRefused)
		return resp, nil
	}}
	pAll := testPipeline(t, exAll)
	if resp, err := pAll.query(req, true); err == nil {
		t.Fatalf("all-REFUSED race must return an error, got response %+v", resp)
	}
}

// NXDOMAIN is a definitive answer, not an empty failure.
func TestUsableAnswer(t *testing.T) {
	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	empty := new(mdns.Msg)
	empty.SetReply(req)
	if usableAnswer(empty) {
		t.Fatal("empty NOERROR must not be usable")
	}
	nx := new(mdns.Msg)
	nx.SetRcode(req, mdns.RcodeNameError)
	if !usableAnswer(nx) {
		t.Fatal("NXDOMAIN must be usable")
	}
	if !usableAnswer(fakeAResponse(req, "1.2.3.4", 60)) {
		t.Fatal("an answer with records must be usable")
	}
}

// The default race list is the two domestic resolvers; 22.22.22.22
// (not a public DNS) must not appear anywhere in it.
func TestDefaultUpstreams(t *testing.T) {
	if !equalStrings(DefaultLocalUpstreams, []string{"223.5.5.5", "119.29.29.29"}) {
		t.Fatalf("DefaultLocalUpstreams = %v, want Ali + Tencent only", DefaultLocalUpstreams)
	}
	p := testPipeline(t, testExchanger())
	for _, up := range p.upstreams() {
		if up == "22.22.22.22:53" {
			t.Fatal("22.22.22.22 must not be in the race list")
		}
	}
	if len(p.upstreams()) != 2 {
		t.Fatalf("default race list = %v, want exactly 2 upstreams", p.upstreams())
	}
}

// D29: the race is domestic-only even when the config carries
// only the legacy merged/remote list (the live server's
// dns.upstream is exactly that: 1.1.1.1/8.8.8.8/9.9.9.9, no split).
// A remote leg in the config must never enter the race.
func TestRaceListIgnoresRemoteUpstreams(t *testing.T) {
	// Live-server shape: merged foreign list, no split.
	p, err := NewPipeline(Config{
		GatewayIP: "203.0.113.10", Engine: testEngine(t),
		Upstream: []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"},
	}, testExchanger())
	if err != nil {
		t.Fatal(err)
	}
	if got := p.upstreams(); !equalStrings(got, []string{"223.5.5.5:53", "119.29.29.29:53"}) {
		t.Fatalf("race list = %v, want domestic only", got)
	}
	// Split shape: an explicit remote leg still stays out.
	p2, err := NewPipeline(Config{
		GatewayIP: "203.0.113.10", Engine: testEngine(t),
		LocalUpstreams:  []string{"223.5.5.5", "119.29.29.29"},
		RemoteUpstreams: []string{"1.1.1.1", "8.8.8.8"},
	}, testExchanger())
	if err != nil {
		t.Fatal(err)
	}
	if got := p2.upstreams(); !equalStrings(got, []string{"223.5.5.5:53", "119.29.29.29:53"}) {
		t.Fatalf("race list = %v, want domestic only", got)
	}
	// Live UpstreamFunc shape (new contract): the func returns
	// the domestic leg only (the runtime wires it to the snapshot's
	// LocalUpstream); the race follows it live, and an empty
	// return falls back to the domestic defaults.
	p3, err := NewPipeline(Config{
		GatewayIP: "203.0.113.10", Engine: testEngine(t),
		UpstreamFunc: func() []string { return []string{"223.6.6.6"} },
	}, testExchanger())
	if err != nil {
		t.Fatal(err)
	}
	if got := p3.upstreams(); !equalStrings(got, []string{"223.6.6.6:53"}) {
		t.Fatalf("race list = %v, want the live domestic leg", got)
	}
	p4, err := NewPipeline(Config{
		GatewayIP: "203.0.113.10", Engine: testEngine(t),
		UpstreamFunc: func() []string { return nil },
	}, testExchanger())
	if err != nil {
		t.Fatal(err)
	}
	if got := p4.upstreams(); !equalStrings(got, []string{"223.5.5.5:53", "119.29.29.29:53"}) {
		t.Fatalf("race list = %v, want domestic defaults", got)
	}
}

// B2 reproduction: ECS must use a compliant mask (/24 IPv4, /56 IPv6)
// — 8.8.8.8 returns REFUSED for 100% of queries carrying ECS /32
// (acceptance §6 B2, 20/20), so the /32 mask must go.
func TestWithECSCompliantMask(t *testing.T) {
	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	out := withECS(req, "139.226.48.1")
	opt := out.IsEdns0()
	if opt == nil || len(opt.Option) != 1 {
		t.Fatalf("ECS option missing: %+v", opt)
	}
	subnet, ok := opt.Option[0].(*mdns.EDNS0_SUBNET)
	if !ok || subnet.Address.String() != "139.226.48.1" || subnet.SourceNetmask != 24 || subnet.Family != 1 {
		t.Fatalf("ECS = %+v, want family 1 /24 139.226.48.1", opt.Option[0])
	}
	// IPv6: /56 (Google Public DNS rejects longer IPv6 ECS prefixes).
	out6 := withECS(req, "2001:db8::1")
	opt6 := out6.IsEdns0()
	if opt6 == nil || len(opt6.Option) != 1 {
		t.Fatalf("IPv6 ECS option missing: %+v", opt6)
	}
	subnet6, ok := opt6.Option[0].(*mdns.EDNS0_SUBNET)
	if !ok || subnet6.SourceNetmask != 56 || subnet6.Family != 2 {
		t.Fatalf("IPv6 ECS = %+v, want family 2 /56", opt6.Option[0])
	}
	if got := withECS(req, ""); got != req {
		t.Fatal("empty ECS subnet must return the request unchanged")
	}
}

// D7-03: a request that already carries EDNS0 gets the ECS option
// appended to its existing OPT — one OPT record only (RFC 6891),
// with the client's UDP size and DO bit preserved.
func TestWithECSReusesExistingOPT(t *testing.T) {
	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	req.SetEdns0(4096, true)
	out := withECS(req, "139.226.48.1")
	if len(out.Extra) != 1 {
		t.Fatalf("Extra = %d records, want exactly 1 OPT (no duplicate)", len(out.Extra))
	}
	opt := out.IsEdns0()
	if opt == nil || opt.UDPSize() != 4096 || !opt.Do() {
		t.Fatalf("OPT = %+v, want UDP size 4096 and DO preserved", opt)
	}
	if len(opt.Option) != 1 {
		t.Fatalf("OPT options = %d, want 1 ECS", len(opt.Option))
	}
	if _, ok := opt.Option[0].(*mdns.EDNS0_SUBNET); !ok {
		t.Fatalf("OPT option = %T, want EDNS0_SUBNET", opt.Option[0])
	}
}

// A client that already sent an EDNS0_SUBNET must not end up
// with a second one appended (strict upstreams answer a doubled
// ECS with FORMERR): withECS replaces it in place.
func TestWithECSReplacesExistingSubnet(t *testing.T) {
	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	req.SetEdns0(1232, false)
	opt := req.IsEdns0()
	opt.Option = append(opt.Option, &mdns.EDNS0_SUBNET{Code: mdns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, SourceScope: 0, Address: net.ParseIP("192.0.2.1")})
	out := withECS(req, "139.226.48.1")
	outOpt := out.IsEdns0()
	if outOpt == nil || len(outOpt.Option) != 1 {
		t.Fatalf("OPT options = %d, want exactly 1 (replaced, not appended)", len(outOpt.Option))
	}
	subnet, ok := outOpt.Option[0].(*mdns.EDNS0_SUBNET)
	if !ok || subnet.Address.String() != "139.226.48.1" {
		t.Fatalf("ECS = %+v, want the new subnet 139.226.48.1", outOpt.Option[0])
	}
}

func TestUpstreamRaceRetriesTruncatedUDPOverTCP(t *testing.T) {
	for _, outcome := range []string{"complete", "truncated", "failure"} {
		t.Run(outcome, func(t *testing.T) {
			ex := &fakeExchanger{handle: func(req *mdns.Msg, network, addr string) (*mdns.Msg, error) {
				if network == "tcp" && outcome == "failure" {
					return nil, errors.New("tcp failed")
				}
				m := fakeAResponse(req, "192.0.2.1", 30)
				m.Truncated = network == "udp" || outcome == "truncated"
				return m, nil
			}}
			p := testPipeline(t, ex)
			p.cfg.Upstream = []string{"192.0.2.53:5353"}
			var reports []bool
			p.OnUpstream = func(ok bool, ms int64) { reports = append(reports, ok) }
			req := new(mdns.Msg).SetQuestion("example.com.", mdns.TypeA)
			got, err := p.lookup(req, "example.com", true)
			ok := outcome == "complete"
			if ok {
				if err != nil || got == nil || got.Truncated || p.state.cache.Len() != 1 {
					t.Fatalf("TCP retry = %v, %v", got, err)
				}
			} else if err == nil || got != nil || p.state.cache.Len() != 0 {
				t.Fatalf("partial reply accepted: %v, %v", got, err)
			}
			calls := ex.Calls()
			if len(calls) != 2 || calls[0].network != "udp" || calls[1].network != "tcp" || calls[0].addr != p.cfg.Upstream[0] || calls[1].addr != calls[0].addr || !calls[1].hasECS {
				t.Fatalf("calls = %+v", calls)
			}
			if len(reports) != 1 || reports[0] != ok {
				t.Fatalf("reports = %v", reports)
			}
		})
	}
}

func TestNonARaceRcodes(t *testing.T) {
	for _, code := range []int{mdns.RcodeSuccess, mdns.RcodeNameError, mdns.RcodeServerFailure, mdns.RcodeRefused, mdns.RcodeFormatError} {
		t.Run(mdns.RcodeToString[code], func(t *testing.T) {
			ex := &fakeExchanger{handle: func(req *mdns.Msg, network, addr string) (*mdns.Msg, error) {
				if addr == "223.5.5.5:53" {
					return new(mdns.Msg).SetRcode(req, mdns.RcodeRefused), nil
				}
				return new(mdns.Msg).SetRcode(req, code), nil
			}}
			p := testPipeline(t, ex)
			got, err := p.query(new(mdns.Msg).SetQuestion("example.com.", mdns.TypeMX), false)
			if code == mdns.RcodeSuccess || code == mdns.RcodeNameError {
				if err != nil || got == nil || got.Rcode != code {
					t.Fatalf("legitimate response lost: %v, %v", got, err)
				}
			} else if err == nil || got != nil {
				t.Fatalf("error won race: %v, %v", got, err)
			}
		})
	}
}

func BenchmarkPipelineCacheHit(b *testing.B) {
	ex := &fakeExchanger{handle: func(req *mdns.Msg, network, addr string) (*mdns.Msg, error) {
		return fakeAResponse(req, "1.2.3.4", 30), nil
	}}
	p, err := NewPipeline(Config{PublicGatewayIP: "203.0.113.10", LocalUpstreams: []string{"192.0.2.1"}}, ex)
	if err != nil {
		b.Fatal(err)
	}
	req := new(mdns.Msg)
	req.SetQuestion("bench.example.", mdns.TypeA)
	if _, err := p.lookup(req, "bench.example", true); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := p.lookup(req, "bench.example", true); err != nil {
			b.Fatal(err)
		}
	}
}
