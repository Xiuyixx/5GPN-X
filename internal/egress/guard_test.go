package egress

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestPublicOnlyDirectRefusesGatewayIP(t *testing.T) {
	ResetGatewayRegistry()
	defer ResetGatewayRegistry()
	SetGatewayIP(net.ParseIP("203.0.113.10"))
	ctx := PublicOnly(context.Background())
	_, err := NewDirectDialer().DialContext(ctx, "203.0.113.10:443")
	if err == nil || !strings.Contains(err.Error(), "self-connection") {
		t.Fatalf("dial gateway IP err=%v, want self-connection refusal", err)
	}
	// Without PublicOnly the guard does not apply (the dial itself
	// would fail on the network instead of the guard; use a refused
	// loopback port to prove the guard stayed out of the way).
	if !IsPublicOnly(ctx) || IsPublicOnly(context.Background()) {
		t.Fatal("PublicOnly context marking is wrong")
	}
}

func TestPublicOnlyDirectRefusesLoopbackDomain(t *testing.T) {
	ResetGatewayRegistry()
	defer ResetGatewayRegistry()
	// localhost resolves to loopback: refused under PublicOnly.
	ctx := PublicOnly(context.Background())
	_, err := NewDirectDialer().DialContext(ctx, "localhost:80")
	if err == nil || !strings.Contains(err.Error(), "self-connection") {
		t.Fatalf("dial localhost err=%v, want self-connection refusal", err)
	}
}

func TestPublicOnlySOCKS5RefusesGatewayHost(t *testing.T) {
	ResetGatewayRegistry()
	defer ResetGatewayRegistry()
	SetGatewayHost("gw.example.test")
	SetGatewayIP(net.ParseIP("203.0.113.10"))
	ctx := PublicOnly(context.Background())
	// Upstream is unroutable on purpose: a refusal must come from
	// the guard before any upstream connection is attempted.
	d := NewSOCKS5Dialer("127.0.0.1:1")
	for _, target := range []string{"gw.example.test:443", "GW.Example.Test.:443", "203.0.113.10:443", "127.0.0.1:443"} {
		if _, err := d.DialContext(ctx, target); err == nil || !strings.Contains(err.Error(), "self-connection") {
			t.Fatalf("SOCKS5 dial %s err=%v, want self-connection refusal", target, err)
		}
	}
	// A non-gateway target passes the guard and fails at the
	// (unroutable) upstream instead.
	if _, err := d.DialContext(ctx, "example.com:443"); err == nil || strings.Contains(err.Error(), "self-connection") {
		t.Fatalf("SOCKS5 dial example.com err=%v, want upstream failure, not guard refusal", err)
	}
	// F7-22: the self-takeover check no longer needs PublicOnly —
	// dialing the gateway's own takeover port is refused even
	// without the mark. Only guardPublicLiteral stays gated, so
	// a non-gateway target still fails at the (unroutable)
	// upstream instead.
	if _, err := d.DialContext(context.Background(), "gw.example.test:443"); err == nil || !strings.Contains(err.Error(), "self-connection") {
		t.Fatalf("SOCKS5 dial without PublicOnly err=%v, want self-connection refusal", err)
	}
	if _, err := d.DialContext(context.Background(), "example.com:443"); err == nil || strings.Contains(err.Error(), "self-connection") {
		t.Fatalf("SOCKS5 dial example.com without PublicOnly err=%v, want upstream failure, not guard refusal", err)
	}
}

func TestGatewayRegistry(t *testing.T) {
	ResetGatewayRegistry()
	defer ResetGatewayRegistry()
	if IsGatewayIP(net.ParseIP("203.0.113.10")) || IsGatewayHost("gw.example.test") {
		t.Fatal("registry not empty after reset")
	}
	SetGatewayIP(net.ParseIP("203.0.113.10"))
	SetGatewayHost("GW.Example.Test.")
	if !IsGatewayIP(net.ParseIP("203.0.113.10")) || !IsGatewayHost("gw.example.test") {
		t.Fatal("registered gateway IP/host not recognised (host match must be case-insensitive)")
	}
	if IsGatewayIP(net.ParseIP("203.0.113.11")) || IsGatewayHost("other.example.test") {
		t.Fatal("unregistered address/host recognised as gateway")
	}
}
