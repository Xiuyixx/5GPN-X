package egress

import (
	"context"
	"errors"
	"testing"
)

// D40: an IPv6-literal target through a SOCKS5 exit with no IPv6
// capability fails fast with ErrNoIPv6 — it must never be handed
// to the bridge to wait out a dial timeout.
func TestSOCKS5DialerGuardsIPv6(t *testing.T) {
	d := NewSOCKS5Dialer("127.0.0.1:1")
	if d.HasIPv6() {
		t.Fatal("fresh SOCKS5 dialer must report no IPv6 (prefer_ipv4 default)")
	}
	_, err := d.DialContext(context.Background(), "[2606:4700:4700::1111]:443")
	if !errors.Is(err, ErrNoIPv6) {
		t.Fatalf("IPv6 literal via no-v6 exit: err = %v, want ErrNoIPv6", err)
	}
	// With the capability probed (D41), the guard lets the dial
	// through: it now fails at the (dead) upstream instead.
	d.SetHasV6(true)
	if !d.HasIPv6() {
		t.Fatal("SetHasV6(true) must stick")
	}
	_, err = d.DialContext(context.Background(), "[2606:4700:4700::1111]:443")
	if errors.Is(err, ErrNoIPv6) {
		t.Fatalf("probed-v6 exit must not fail fast: %v", err)
	}
	if err == nil {
		t.Fatal("dial to a dead upstream must fail")
	}
}

// D40 (UDP): the same guard on the SOCKS5 UDP dialer.
func TestSOCKS5UDPDialerGuardsIPv6(t *testing.T) {
	d := NewSOCKS5UDPDialer("127.0.0.1:1")
	if d.HasIPv6() {
		t.Fatal("fresh SOCKS5 UDP dialer must report no IPv6 (prefer_ipv4 default)")
	}
	_, err := d.DialUDP(context.Background(), "[2606:4700:4700::1111]:443")
	if !errors.Is(err, ErrNoIPv6) {
		t.Fatalf("IPv6 literal via no-v6 UDP exit: err = %v, want ErrNoIPv6", err)
	}
	d.SetHasV6(true)
	_, err = d.DialUDP(context.Background(), "[2606:4700:4700::1111]:443")
	if errors.Is(err, ErrNoIPv6) {
		t.Fatalf("probed-v6 UDP exit must not fail fast: %v", err)
	}
	if err == nil {
		t.Fatal("dial to a dead upstream must fail")
	}
}
