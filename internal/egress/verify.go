// Exit verification: end-to-end checks through a SOCKS5 bridge
// (5gpn-next manage.verifyEgress / egress.ProbeSocks5IPv6,
// converged here as the single implementation; the dataplane
// process.Manager.Add registration gate and the health prober call
// into the same primitives).
//
// Both checks distrust the SOCKS CONNECT reply on purpose: sing-box
// (like mihomo) answers CONNECT optimistically and only then dials
// upstream, so a successful reply proves nothing about the path.
// Only bytes flowing end to end count.
package egress

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// VerifyTarget is one plain-HTTP end-to-end probe target.
type VerifyTarget struct {
	Host string // e.g. "cp.cloudflare.com"
	Port string // e.g. "80"; "" means 80
	Path string // e.g. "/generate_204"
}

// VerifyTargets is the registration-gate target list, in order
// (5gpn-next verifyEgress: cp.cloudflare.com, then
// www.gstatic.com). Plain HTTP :80: the point is end-to-end data
// flow, not certificate validation.
var VerifyTargets = []VerifyTarget{
	{Host: "cp.cloudflare.com", Port: "80", Path: "/generate_204"},
	{Host: "www.gstatic.com", Port: "80", Path: "/generate_204"},
}

// VerifyEgress verifies the whole chain through the SOCKS5 bridge
// at addr: a real HTTP GET /generate_204 that returns an HTTP
// response. Any target passing is enough. The timeout bounds the
// whole verification (callers pass 8s on switch, 12s on add).
//
// Use it BEFORE registering or switching to an exit: a bridge
// whose upstream is dead must never become the current exit.
func VerifyEgress(addr string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	dialer := NewSOCKS5Dialer(addr)
	var lastErr error
	for _, t := range VerifyTargets {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("verify egress %s: %w", addr, err)
		}
		if err := verifyTarget(ctx, dialer, t); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	return fmt.Errorf("verify egress %s: no target answered end to end: %w", addr, lastErr)
}

func verifyTarget(ctx context.Context, dialer *SOCKS5Dialer, t VerifyTarget) error {
	port := t.Port
	if port == "" {
		port = "80"
	}
	conn, err := dialer.dialRaw(ctx, net.JoinHostPort(t.Host, port))
	if err != nil {
		return fmt.Errorf("SOCKS dial %s: %w", t.Host, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", t.Path, t.Host); err != nil {
		return fmt.Errorf("GET %s: %w", t.Path, err)
	}
	buf := make([]byte, 16)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return fmt.Errorf("read response from %s (upstream may be dead after SOCKS accept): %w", t.Host, err)
	}
	if !strings.HasPrefix(string(buf), "HTTP/") {
		return fmt.Errorf("unexpected response from %s: %q", t.Host, string(buf))
	}
	return nil
}

// IPv6ProbeTarget is one IPv6 literal + the SNI for its TLS
// handshake.
type IPv6ProbeTarget struct {
	Addr string // IPv6 literal, e.g. "2606:4700:4700::1111"
	Port string // e.g. "443"; "" means 443
	SNI  string // e.g. "one.one.one.one"
}

// IPv6ProbeTargets must ALL pass for the exit to count as
// IPv6-capable (5gpn-next probeV6Targets: one target passing is
// over-optimistic — production showed Cloudflare v6 reachable
// while most Meta edges were not, and claiming v6 then makes iOS
// prefer a broken IPv6 path over working IPv4).
var IPv6ProbeTargets = []IPv6ProbeTarget{
	{Addr: "2606:4700:4700::1111", SNI: "one.one.one.one"},                // Cloudflare
	{Addr: "2001:4860:4860::8888", SNI: "dns.google"},                     // Google
	{Addr: "2a03:2880:f10f:83:face:b00c:0:25de", SNI: "www.whatsapp.net"}, // Meta edge
}

// ProbeSocks5IPv6 reports whether the SOCKS5 bridge at addr can
// genuinely relay IPv6: a real TLS handshake to every
// IPv6ProbeTargets literal through it. Only looking at the SOCKS
// reply would give false positives (optimistic CONNECT, see
// above). InsecureSkipVerify is deliberate: this is a
// connectivity probe to fixed targets carrying no sensitive data,
// not a trust decision. timeout bounds each target attempt.
func ProbeSocks5IPv6(addr string, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	dialer := NewSOCKS5Dialer(addr)
	for _, t := range IPv6ProbeTargets {
		if !probeIPv6One(dialer, t, timeout) {
			return false
		}
	}
	return true
}

func probeIPv6One(dialer *SOCKS5Dialer, t IPv6ProbeTarget, timeout time.Duration) bool {
	port := t.Port
	if port == "" {
		port = "443"
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := dialer.dialRaw(ctx, net.JoinHostPort(t.Addr, port))
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	tc := tls.Client(conn, &tls.Config{
		ServerName:         t.SNI,
		InsecureSkipVerify: true, //nolint:gosec // connectivity probe only, see ProbeSocks5IPv6
	})
	return tc.HandshakeContext(ctx) == nil
}
