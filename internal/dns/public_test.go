package dns

import (
	"context"
	"testing"

	mdns "github.com/miekg/dns"
)

// RealIPForClient reproduction (5gpn-next dot.go model): a public
// source (the phone's carrier IP — H-B, no 172.22 identity) must get
// the same per-decision answers as a client, except synthesised
// answers use the public gateway IP (the address the phone can
// actually route to) instead of the in-network 172.22.0.1. Pre-fix
// every public A query without an explicit rule hit is REFUSED, so
// the phone gets no IP for any foreign site.
func TestPublicSourcePolicyGatedDNS(t *testing.T) {
	ex := testExchanger()
	p, err := NewPipeline(Config{
		GatewayIP: "203.0.113.10", PublicGatewayIP: "198.51.100.9",
		Engine: testEngine(t),
	}, ex)
	if err != nil {
		t.Fatal(err)
	}
	const publicIP = "203.0.113.7" // carrier public IP, not 172.22/16

	// Explicit direct rule hit (RULE-SET,cn-domain): the real IP.
	resp := serve(t, p, "baidu.com", mdns.TypeA, publicIP)
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "93.184.216.34" {
		t.Fatalf("public baidu.com A = %v, want real 93.184.216.34", resp.Answer)
	}

	// GEOIP second net (resolves to a CN address): the real IP.
	resp = serve(t, p, "geo.example", mdns.TypeA, publicIP)
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "203.0.113.99" {
		t.Fatalf("public geo.example A = %v, want real 203.0.113.99 (GEOIP,cn)", resp.Answer)
	}

	// Explicit proxy rule hit: synthesised PUBLIC gateway IP, so
	// the phone can route to the gateway and the TCP/QUIC
	// takeover can dial by SNI.
	resp = serve(t, p, "google.com", mdns.TypeA, publicIP)
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "198.51.100.9" {
		t.Fatalf("public google.com A = %v, want synthesised public gateway 198.51.100.9", resp.Answer)
	}

	// Explicit block: NXDOMAIN, as for clients.
	resp = serve(t, p, "dns.google", mdns.TypeA, publicIP)
	if resp.Rcode != mdns.RcodeNameError || len(resp.Answer) != 0 {
		t.Fatalf("public dns.google = rcode %d answers %d, want NXDOMAIN/0", resp.Rcode, len(resp.Answer))
	}

	// Unmatched domain (FINAL fallthrough, no rule hit): no longer
	// REFUSED — 5gpn-next realIPForClient synthesises FINAL to the
	// gateway IP ("unmatched traffic leaves via the gateway's
	// public IP"), otherwise every foreign site is dark.
	resp = serve(t, p, "example.com", mdns.TypeA, publicIP)
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "198.51.100.9" {
		t.Fatalf("public example.com A = %v, want synthesised public gateway 198.51.100.9 (FINAL)", resp.Answer)
	}

	// AAAA for a public source is NODATA (IPv4-only gateway), never
	// a refused lookup — the phone's resolver must not treat the
	// resolver itself as broken.
	resp = serve(t, p, "baidu.com", mdns.TypeAAAA, publicIP)
	if resp.Rcode != mdns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("public baidu.com AAAA = rcode %d answers %d, want empty NOERROR", resp.Rcode, len(resp.Answer))
	}

	// Non-A, non-NODATA types stay REFUSED for public sources: there
	// is no policy decision to answer them with.
	resp = serve(t, p, "baidu.com", mdns.TypeMX, publicIP)
	if resp.Rcode != mdns.RcodeRefused {
		t.Fatalf("public baidu.com MX = rcode %d, want REFUSED", resp.Rcode)
	}

	// A 172.22 client gets the PUBLIC gateway IP too when one is
	// configured: on a public deployment the server has no
	// 172.22.0.1 interface at all, so handing a 172.22 source
	// (carrier CGNAT, e.g. 172.22.2.87) the in-network address
	// gives it a dead IP it cannot route to — it queries DoT
	// fine but makes zero takeover connections. Only when no
	// public gateway IP is configured (pure intranet deployment)
	// do 172.22 clients get the in-network GatewayIP.
	resp = serve(t, p, "example.com", mdns.TypeA, "172.22.1.5")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "198.51.100.9" {
		t.Fatalf("client example.com A = %v, want synthesised public gateway 198.51.100.9", resp.Answer)
	}
	resp = serve(t, p, "google.com", mdns.TypeA, "172.22.1.5")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "198.51.100.9" {
		t.Fatalf("client google.com A = %v, want synthesised public gateway 198.51.100.9", resp.Answer)
	}
}

// PublicGatewayIP unset falls back to GatewayIP: a config that
// only names the in-network gateway keeps answering public sources
// with it (the old single-address behaviour).
func TestPublicSourceGatewayIPFallback(t *testing.T) {
	ex := testExchanger()
	p := testPipeline(t, ex) // GatewayIP 203.0.113.10, no PublicGatewayIP
	resp := serve(t, p, "google.com", mdns.TypeA, "203.0.113.7")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "203.0.113.10" {
		t.Fatalf("public google.com A = %v, want fallback synthesised 203.0.113.10", resp.Answer)
	}
	resp = serve(t, p, "example.com", mdns.TypeA, "203.0.113.7")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "203.0.113.10" {
		t.Fatalf("public example.com A = %v, want fallback synthesised 203.0.113.10 (FINAL)", resp.Answer)
	}
	// Pure intranet deployment (no public gateway IP): a 172.22
	// client still gets the in-network GatewayIP.
	resp = serve(t, p, "google.com", mdns.TypeA, "172.22.1.5")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "203.0.113.10" {
		t.Fatalf("client google.com A = %v, want fallback synthesised 203.0.113.10", resp.Answer)
	}
}

// B1: the per-source-IP rate limit refuses only queries that
// need an upstream lookup (D7-01). Locally answerable queries —
// a short-circuit proxy synthesis, an AAAA NODATA — are exempt
// and stay answered even after the burst is spent.
func TestPublicSourceRateLimited(t *testing.T) {
	ex := testExchanger()
	p, err := NewPipeline(Config{
		GatewayIP: "203.0.113.10", Engine: testEngine(t),
		// Burst 2, refill 1/minute: no refill inside the test.
		PublicRatePerMin: 1, PublicRateBurst: 2,
	}, ex)
	if err != nil {
		t.Fatal(err)
	}
	const ip = "203.0.113.7"
	// Two lookup-needing queries inside the burst are answered
	// (explicit direct hits still need the upstream answer).
	for _, q := range []string{"baidu.com", "www.baidu.com"} {
		resp := serve(t, p, q, mdns.TypeA, ip)
		if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "93.184.216.34" {
			t.Fatalf("public %s A = %v, want real 93.184.216.34 (inside burst)", q, resp.Answer)
		}
	}
	// The third lookup-needing query, over the burst, is REFUSED
	// and counted.
	resp := serve(t, p, "geo.example", mdns.TypeA, ip)
	if resp.Rcode != mdns.RcodeRefused {
		t.Fatalf("over-limit public query = rcode %d, want REFUSED", resp.Rcode)
	}
	if n := p.PublicRateLimited(); n != 1 {
		t.Fatalf("PublicRateLimited() = %d, want 1", n)
	}
	// A short-circuit proxy synthesis needs no upstream query, so
	// it is exempt from the limiter even after the burst is spent.
	resp = serve(t, p, "google.com", mdns.TypeA, ip)
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "203.0.113.10" {
		t.Fatalf("over-limit public google.com A = %v, want synthesised 203.0.113.10 (locally answerable, exempt)", resp.Answer)
	}
	// An AAAA NODATA is likewise exempt.
	resp = serve(t, p, "baidu.com", mdns.TypeAAAA, ip)
	if resp.Rcode != mdns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("over-limit public baidu.com AAAA = rcode %d answers %d, want empty NOERROR (exempt)", resp.Rcode, len(resp.Answer))
	}
	if n := p.PublicRateLimited(); n != 1 {
		t.Fatalf("PublicRateLimited() = %d after exempt queries, want still 1", n)
	}
	// Another source IP has its own bucket and is unaffected.
	resp = serve(t, p, "baidu.com", mdns.TypeA, "203.0.113.8")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "93.184.216.34" {
		t.Fatalf("other-IP public baidu.com A = %v, want real 93.184.216.34", resp.Answer)
	}
	if n := p.PublicRateLimited(); n != 1 {
		t.Fatalf("PublicRateLimited() = %d after other-IP query, want still 1", n)
	}
}

// localModeDecider mimics an engine whose explicit direct rule
// hits every domain (Index >= 0, a real rule hit — there is no
// mode short-circuit in the engine anymore, and no
// policy.ModeDecisionIndex ever existed). Under the 5gpn-next
// realIPForClient contract (Decision.RealIP: direct && Index >= 0)
// a DIRECT hit answers with the real IP, for public sources as
// for clients.
type localModeDecider struct{ fakeDecider }

func (localModeDecider) ShortCircuit(host string, _ int) (Decision, bool) {
	return Decision{Action: "DIRECT", Index: 0, Rule: "DOMAIN-SUFFIX,example.com,direct"}, true
}

func (localModeDecider) Decide(_ context.Context, _ string, _ int) Decision {
	return Decision{Action: "DIRECT", Index: 0, Rule: "DOMAIN-SUFFIX,example.com,direct"}
}

func TestPublicSourceLocalModeDirect(t *testing.T) {
	ex := testExchanger()
	p, err := NewPipeline(Config{GatewayIP: "203.0.113.10", PublicGatewayIP: "198.51.100.9", Engine: localModeDecider{}}, ex)
	if err != nil {
		t.Fatal(err)
	}
	resp := serve(t, p, "baidu.com", mdns.TypeA, "203.0.113.7")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "93.184.216.34" {
		t.Fatalf("public baidu.com in local mode A = %v, want real 93.184.216.34 (mode short-circuit is direct)", resp.Answer)
	}
	resp = serve(t, p, "baidu.com", mdns.TypeA, "172.22.1.5")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "93.184.216.34" {
		t.Fatalf("client baidu.com in local mode A = %v, want real 93.184.216.34 (unchanged)", resp.Answer)
	}
}

// namedExitDecider mimics an engine whose explicit proxy rule
// hits every domain (Index >= 0, a real rule hit). That is a proxy
// decision, not direct, so a public source must be synthesised to
// the PUBLIC gateway IP — the phone then connects to the gateway
// and the takeover dials via the named exit — never REFUSED and
// never the real IP.
type namedExitDecider struct{ fakeDecider }

func (namedExitDecider) ShortCircuit(host string, _ int) (Decision, bool) {
	return Decision{Action: "node1", Index: 10, Rule: "DOMAIN-SUFFIX,example.com,proxy:node1"}, true
}

func (namedExitDecider) Decide(_ context.Context, _ string, _ int) Decision {
	return Decision{Action: "node1", Index: 10, Rule: "DOMAIN-SUFFIX,example.com,proxy:node1"}
}

func TestPublicSourceNamedExitModeSynthesised(t *testing.T) {
	ex := testExchanger()
	p, err := NewPipeline(Config{GatewayIP: "203.0.113.10", PublicGatewayIP: "198.51.100.9", Engine: namedExitDecider{}}, ex)
	if err != nil {
		t.Fatal(err)
	}
	resp := serve(t, p, "google.com", mdns.TypeA, "203.0.113.7")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "198.51.100.9" {
		t.Fatalf("public google.com in named-exit mode A = %v, want synthesised public gateway 198.51.100.9", resp.Answer)
	}
	resp = serve(t, p, "google.com", mdns.TypeA, "172.22.1.5")
	if a, ok := resp.Answer[0].(*mdns.A); !ok || a.A.String() != "198.51.100.9" {
		t.Fatalf("client google.com in named-exit mode A = %v, want synthesised public gateway 198.51.100.9", resp.Answer)
	}
}
