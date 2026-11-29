package whatsapp

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		name    string
		data    []byte
		route   Route
		version string
	}{
		{"ed known head", []byte{0x45, 0x44, 0x00, 0x01, 0x00}, RouteWhatsApp, "known"},
		{"wa known head", []byte{0x57, 0x41, 0x06, 0x03, 0x00}, RouteWhatsApp, "known"},
		{"ed new", []byte{'E', 'D', 0x00, 0x02}, RouteWhatsApp, "new"},
		{"wa short", []byte{'W', 'A'}, RouteWhatsApp, "new"},
		{"plain tls", []byte{0x16, 0x03, 0x01, 0x00, 0x00}, RouteBackend, ""},
		{"http", []byte("GET / HTTP"), RouteBackend, ""},
		{"empty", nil, RouteBackend, ""},
		{"single byte E", []byte{'E'}, RouteBackend, ""},
		{"lowercase ed", []byte{'e', 'd', 0, 0}, RouteBackend, ""},
	}
	for _, tc := range cases {
		route, version := Classify(tc.data)
		if route != tc.route || version != tc.version {
			t.Errorf("%s: Classify=%q/%q, want %q/%q", tc.name, route, version, tc.route, tc.version)
		}
	}
}

func TestParseHostPort(t *testing.T) {
	cases := []struct {
		in   string
		def  int
		host string
		port int
	}{
		{"127.0.0.1:8443", 8443, "127.0.0.1", 8443},
		{"[::1]:8443", 8443, "::1", 8443},
		{"[::1]:bad", 8443, "::1", 8443},
		{"2001:db8::1", 53, "2001:db8::1", 53},
		{"example.com", 53, "example.com", 53},
		{"host:abc", 53, "host:abc", 53},
		{"1.1.1.1", 53, "1.1.1.1", 53},
	}
	for _, tc := range cases {
		host, port := parseHostPort(tc.in, tc.def)
		if host != tc.host || port != tc.port {
			t.Errorf("parseHostPort(%q)=%q:%d, want %q:%d", tc.in, host, port, tc.host, tc.port)
		}
	}
}

func TestBuildDNSQueryAndParseAnswers(t *testing.T) {
	packet, question := BuildDNSQuery("g.whatsapp.net", 0x1234)
	if len(packet) != 12+len(question) {
		t.Fatalf("packet len %d, want %d", len(packet), 12+len(question))
	}
	if got := binary.BigEndian.Uint16(packet[0:2]); got != 0x1234 {
		t.Fatalf("txid %x, want 1234", got)
	}
	if got := binary.BigEndian.Uint16(packet[2:4]); got != 0x0100 {
		t.Fatalf("flags %x, want 0100", got)
	}

	// Craft a response: question echo + CNAME + A record.
	resp := append([]byte(nil), packet[:12]...)
	resp[2], resp[3] = 0x81, 0x80
	binary.BigEndian.PutUint16(resp[6:8], 2)
	resp = append(resp, question...)
	// CNAME answer (compressed name pointer to question).
	resp = append(resp, 0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x0c)
	// A answer: 8.8.4.4.
	resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 8, 8, 4, 4)

	got := ParseDNSAnswers(resp, 0x1234, question)
	if len(got) != 1 || got[0] != "8.8.4.4" {
		t.Fatalf("ParseDNSAnswers=%v, want [8.8.4.4]", got)
	}
	if got := ParseDNSAnswers(resp, 0x9999, question); len(got) != 0 {
		t.Errorf("wrong txid accepted: %v", got)
	}
	// QR bit cleared.
	noQR := append([]byte(nil), resp...)
	noQR[2], noQR[3] = 0x01, 0x00
	if got := ParseDNSAnswers(noQR, 0x1234, question); len(got) != 0 {
		t.Errorf("response without QR accepted: %v", got)
	}
	if got := ParseDNSAnswers(resp[:10], 0x1234, question); len(got) != 0 {
		t.Errorf("truncated response accepted: %v", got)
	}
	// Question mismatch.
	_, otherQ := BuildDNSQuery("example.com", 0x1234)
	if got := ParseDNSAnswers(resp, 0x1234, otherQ); len(got) != 0 {
		t.Errorf("question mismatch accepted: %v", got)
	}
}

func TestIsGlobalIP(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8":              true,
		"1.1.1.1":              true,
		"10.0.0.1":             false,
		"172.22.0.5":           false,
		"192.168.1.1":          false,
		"100.64.0.1":           false, // CGNAT shared space
		"127.0.0.1":            false,
		"169.254.1.1":          false,
		"224.0.0.1":            false,
		"0.0.0.0":              false,
		"203.0.113.9":          false, // documentation
		"192.0.2.1":            false, // documentation
		"2001:db8::1":          false, // documentation
		"::1":                  false,
		"fe80::1":              false,
		"2606:4700:4700::1111": true,
	}
	for s, want := range cases {
		if got := IsGlobalIP(net.ParseIP(s)); got != want {
			t.Errorf("IsGlobalIP(%s)=%v, want %v", s, got, want)
		}
	}
}

// stubQuery returns canned answers per resolver address and counts calls.
// It stands in for real UDP sockets, which this sandbox blocks on sendto
// (same known limitation as lib/TestConfiguredDNS); the wire format itself
// is covered by TestBuildDNSQueryAndParseAnswers.
func stubResolver(cfg ShimConfig, answers map[string][]string, calls *int) *Resolver {
	r := NewResolver(cfg)
	r.query = func(host, resolver string) []string {
		*calls++
		return answers[resolver]
	}
	return r
}

func TestResolveEdgeWithStubResolver(t *testing.T) {
	calls := 0
	cfg := DefaultShimConfig()
	cfg.Resolvers = []string{"1.1.1.1", "8.8.8.8"}
	r := stubResolver(cfg, map[string][]string{"1.1.1.1": {"8.8.4.4"}}, &calls)
	got := r.ResolveEdge()
	if len(got) != 1 || got[0] != "8.8.4.4" {
		t.Fatalf("ResolveEdge=%v, want [8.8.4.4]", got)
	}
	if calls != 1 {
		t.Fatalf("queries=%d, want 1", calls)
	}
	// Second call within the 60s TTL must use the cache (no new query).
	if got := r.ResolveEdge(); len(got) != 1 || got[0] != "8.8.4.4" {
		t.Fatalf("cached ResolveEdge=%v", got)
	}
	if calls != 1 {
		t.Fatalf("cache not used: %d queries, want 1", calls)
	}
}

func TestResolveEdgeFallsBackToNextResolver(t *testing.T) {
	calls := 0
	cfg := DefaultShimConfig()
	cfg.Resolvers = []string{"1.1.1.1", "8.8.8.8"}
	r := stubResolver(cfg, map[string][]string{"8.8.8.8": {"8.8.4.4"}}, &calls)
	if got := r.ResolveEdge(); len(got) != 1 || got[0] != "8.8.4.4" {
		t.Fatalf("ResolveEdge=%v, want [8.8.4.4]", got)
	}
	if calls != 2 {
		t.Fatalf("queries=%d, want 2 (first resolver empty, second answers)", calls)
	}
}

func TestResolveEdgeFiltersSelfAndNonGlobal(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "203.0.113.9", "100.64.0.1"} {
		calls := 0
		cfg := DefaultShimConfig()
		cfg.Resolvers = []string{"1.1.1.1"}
		r := stubResolver(cfg, map[string][]string{"1.1.1.1": {ip}}, &calls)
		if got := r.ResolveEdge(); len(got) != 0 {
			t.Errorf("ResolveEdge for %s=%v, want []", ip, got)
		}
	}
}

func TestResolveEdgeIPLiteralHost(t *testing.T) {
	cfg := DefaultShimConfig()
	cfg.WAHost = "8.8.4.4"
	if got := NewResolver(cfg).ResolveEdge(); len(got) != 1 || got[0] != "8.8.4.4" {
		t.Fatalf("IP literal ResolveEdge=%v", got)
	}
	cfg.WAHost = "127.0.0.1"
	if got := NewResolver(cfg).ResolveEdge(); len(got) != 0 {
		t.Fatalf("self IP literal ResolveEdge=%v, want []", got)
	}
}
