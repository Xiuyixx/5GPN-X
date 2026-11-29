package egress

import (
	"context"
	"net"
	"testing"
	"time"
)

// fakeProber returns a canned state; used to test ProbeStateFor
// routing without touching the network.
type fakeProber struct{ state ProbeState }

func (f fakeProber) Probe(context.Context, string, int) ProbeState { return f.state }

func TestProbeStateForShortCircuits(t *testing.T) {
	ctx := context.Background()
	never := fakeProber{ProbeUP}
	cases := []struct {
		typ, host string
		port      int
		want      ProbeState
	}{
		{"wireguard", "10.0.0.1", 51820, ProbeUDPUntested},
		{"hysteria2", "10.0.0.1", 443, ProbeUDPUntested},
		{"tuic", "10.0.0.1", 443, ProbeUDPUntested},
		{"shadowsocks", "", 8388, ProbeUnknown},
		{"shadowsocks", "10.0.0.1", 0, ProbeUnknown},
		{"shadowsocks", "10.0.0.1", 8388, ProbeUP},
	}
	for _, tc := range cases {
		if got := ProbeStateFor(ctx, tc.typ, tc.host, tc.port, never); got != tc.want {
			t.Errorf("ProbeStateFor(%q,%q,%d) = %q, want %q", tc.typ, tc.host, tc.port, got, tc.want)
		}
	}
}

func TestDirectProberLocalTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	p := NewDirectProber()
	if got := p.Probe(context.Background(), "127.0.0.1", addr.Port); got != ProbeUP {
		t.Fatalf("listening port: got %q, want UP", got)
	}
	// A closed port on loopback refuses: DOWN, not UNKNOWN.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln2.Addr().(*net.TCPAddr).Port
	_ = ln2.Close()
	if got := p.Probe(context.Background(), "127.0.0.1", closed); got != ProbeDOWN {
		t.Fatalf("closed port: got %q, want DOWN", got)
	}
	// Invalid port: UNKNOWN.
	if got := p.Probe(context.Background(), "127.0.0.1", 0); got != ProbeUnknown {
		t.Fatalf("port 0: got %q, want UNKNOWN", got)
	}
	if got := p.Probe(context.Background(), "127.0.0.1", 70000); got != ProbeUnknown {
		t.Fatalf("port 70000: got %q, want UNKNOWN", got)
	}
}

func TestDirectProberDNSErrorAndTimeout(t *testing.T) {
	// NOTE: this sandbox has a transparent proxy (every hostname
	// resolves, every TCP connect succeeds), so DNS/timeout behaviour
	// cannot be observed against the live network. The resolver is
	// injected instead; the dial path is covered by the loopback
	// tests above.
	p := NewDirectProber()
	// Resolver failure -> DNS_ERROR, never DOWN: the original comment
	// says a resolver error is not proof the node is down.
	p.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return nil, &net.DNSError{IsNotFound: true, Name: "node.example"}
	}
	if got := p.Probe(context.Background(), "node.example", 8388); got != ProbeDNSError {
		t.Fatalf("resolver failure: got %q, want DNS_ERROR", got)
	}
	// Resolver that hangs until the probe deadline -> TIMEOUT.
	p.lookup = func(ctx context.Context, _ string) ([]net.IPAddr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	p.Timeout = 200 * time.Millisecond
	start := time.Now()
	if got := p.Probe(context.Background(), "node.example", 8388); got != ProbeTimeout {
		t.Fatalf("hanging resolver: got %q, want TIMEOUT", got)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("probe did not respect its deadline: %v", elapsed)
	}
}
