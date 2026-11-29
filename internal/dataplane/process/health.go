package process

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
)

// Health check design (spike §8 item 6, route (ii)).
//
// Chosen: end-to-end probing through the instance's own loopback
// SOCKS5 inbound — NOT the Clash API and NOT a urltest group.
//
//   - Clash API would need experimental.clash_api (external
//     controller + secret) in every instance config, an extra
//     secret to manage and an extra attack surface, and it still
//     only proves the API is up plus a proxy delay — not the path
//     real traffic takes.
//   - A urltest outbound group lives inside sing-box config and
//     its result is only readable via that same Clash API.
//   - The local-inbound probe needs no extra config surface
//     beyond the SOCKS inbound the bridge already has, exercises
//     exactly the path the Go takeover dials (SOCKS inbound ->
//     outbound -> upstream), and its result is a plain Go value
//     the management plane can read directly.
//
// What counts as UP: a real HTTP GET /generate_204 through the
// SOCKS5 inbound that returns an HTTP response. A SOCKS CONNECT
// reply alone is NOT enough: sing-box (like mihomo) replies to
// CONNECT optimistically and only then dials upstream, so a dead
// upstream hangs silently after a successful reply — a
// SOCKS-only check is a false positive (NEXT_ALIGNMENT.md §2.4,
// the hinet incident). The HTTP request forces bytes to flow
// end to end.
//
// IPv6 capability is a separate flag, probed with real TLS
// handshakes to IPv6 literals (same false-positive reasoning:
// all targets must pass, or the instance is treated as
// IPv4-only and the Go layer fails IPv6 targets fast instead of
// letting clients hang on them).

// ValidateTarget is one GET /generate_204 probe target.
type ValidateTarget struct {
	Host string // e.g. "cp.cloudflare.com"
	Port string // e.g. "80"; "" means 80
	Path string // e.g. "/generate_204"
}

// ValidateTargets is the registration-gate target list, in order
// (5gpn-next verifyEgress: cp.cloudflare.com, then
// www.gstatic.com). Plain HTTP :80: the point is end-to-end data
// flow, not certificate validation. Tests override this var with a
// local target; production code must not mutate it concurrently.
var ValidateTargets = []ValidateTarget{
	{Host: "cp.cloudflare.com", Port: "80", Path: "/generate_204"},
	{Host: "www.gstatic.com", Port: "80", Path: "/generate_204"},
}

// IPv6ProbeTarget is one IPv6 literal + the SNI for its TLS
// handshake.
type IPv6ProbeTarget struct {
	Addr string // IPv6 literal, e.g. "2606:4700:4700::1111"
	Port string // e.g. "443"; "" means 443
	SNI  string // e.g. "one.one.one.one"
}

// IPv6ProbeTargets must ALL pass for HasIPv6 (5gpn-next
// probeV6Targets: one target passing is over-optimistic —
// production showed Cloudflare v6 reachable while most Meta
// edges were not). Tests override this var with a local target.
var IPv6ProbeTargets = []IPv6ProbeTarget{
	{Addr: "2606:4700:4700::1111", SNI: "one.one.one.one"},                // Cloudflare
	{Addr: "2001:4860:4860::8888", SNI: "dns.google"},                     // Google
	{Addr: "2a03:2880:f10f:83:face:b00c:0:25de", SNI: "www.whatsapp.net"}, // Meta edge
}

// HealthStatus is one end-to-end health result, readable by the
// management plane (internal/egress, 5gpn-ctl --check-exits).
type HealthStatus struct {
	Name    string
	At      time.Time
	State   egress.ProbeState // UP / DOWN / TIMEOUT / UNKNOWN
	Latency time.Duration
	// HasIPv6 is true only when the IPv6 TLS probe passed on
	// this check (false when the instance is down or v6 failed).
	HasIPv6 bool
	// Detail carries the last probe error / target for diagnosis.
	Detail string
}

// Health runs one end-to-end probe round (GET /generate_204) and,
// when that passes, the IPv6 TLS probe. It records HasIPv6 on the
// instance. When the instance is not running the state is DOWN;
// when no SOCKS port is assigned it is UNKNOWN (the bridge config
// has no probe inbound — a config-generation gap, not a dead
// exit).
func (in *Instance) Health(ctx context.Context) HealthStatus {
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now()
	if !in.Running() {
		return HealthStatus{Name: in.cfg.Name, At: now, State: egress.ProbeDOWN, Detail: "instance not running"}
	}
	if in.SocksAddr() == "" {
		return HealthStatus{Name: in.cfg.Name, At: now, State: egress.ProbeUnknown, Detail: "no SOCKS port assigned: bridge config has no probe inbound"}
	}
	ctx, cancel := context.WithTimeout(ctx, in.probeTimeout())
	defer cancel()
	state, latency, detail := in.probeOnce(ctx)
	hasV6 := false
	if state == egress.ProbeUP {
		hasV6 = in.ProbeIPv6(ctx)
	}
	in.setHasIPv6(hasV6)
	return HealthStatus{Name: in.cfg.Name, At: now, State: state, Latency: latency, HasIPv6: hasV6, Detail: detail}
}

func (in *Instance) probeTimeout() time.Duration {
	// Bound a health round: two targets at 5s each worst case.
	return 10 * time.Second
}

func (in *Instance) setHasIPv6(v bool) {
	in.memMu.Lock()
	defer in.memMu.Unlock()
	in.hasIPv6 = v
}

// probeOnce tries each ValidateTarget once, in order, until one
// returns an HTTP response. It returns the egress ProbeState for
// the round (UP on first success, TIMEOUT when the context
// expired mid-probe, DOWN otherwise, with the last error as
// detail).
func (in *Instance) probeOnce(ctx context.Context) (egress.ProbeState, time.Duration, string) {
	start := time.Now()
	var lastErr string
	for _, t := range ValidateTargets {
		if err := ctx.Err(); err != nil {
			return egress.ProbeTimeout, time.Since(start), "probe deadline exceeded"
		}
		attemptCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := in.probeTarget(attemptCtx, t)
		cancel()
		if err == nil {
			return egress.ProbeUP, time.Since(start), t.Host + t.Path
		}
		lastErr = err.Error()
		if ctx.Err() != nil {
			return egress.ProbeTimeout, time.Since(start), lastErr
		}
	}
	return egress.ProbeDOWN, time.Since(start), lastErr
}

// probeTarget dials the target through the instance's SOCKS5
// inbound and performs a real HTTP GET, requiring an HTTP status
// line back. The hostname is passed to SOCKS as a domain so the
// instance (not the local resolver) resolves it — the socks5h
// semantic (spike §8 item 4).
func (in *Instance) probeTarget(ctx context.Context, t ValidateTarget) error {
	port := t.Port
	if port == "" {
		port = "80"
	}
	dialer := egress.NewSOCKS5Dialer(in.SocksAddr())
	conn, err := dialer.DialContext(ctx, net.JoinHostPort(t.Host, port))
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

// Validate is the registration gate (5gpn-next verifyEgress): it
// retries probe rounds until one succeeds or ctx expires — a
// sing-box that has just started needs time before its first
// upstream dial succeeds. Callers pass a bounded ctx (Manager.Add
// uses 12s). A nil error means end-to-end data flows through the
// instance; any error means the instance must not be registered.
func (in *Instance) Validate(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var last string
	for {
		state, _, detail := in.probeOnce(ctx)
		if state == egress.ProbeUP {
			return nil
		}
		last = detail
		if ctx.Err() != nil {
			return fmt.Errorf("end-to-end validation failed for %q: %s", in.cfg.Name, last)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("end-to-end validation failed for %q: %s", in.cfg.Name, last)
		case <-time.After(700 * time.Millisecond):
		}
	}
}

// ProbeIPv6 reports whether the instance can genuinely dial IPv6
// targets: a real TLS handshake to every IPv6ProbeTargets literal
// through the SOCKS inbound. InsecureSkipVerify is deliberate
// (as in 5gpn-next): this is a connectivity probe to fixed
// targets carrying no sensitive data, not a trust decision —
// verifying the chain would only add failure modes.
// It returns false when the instance is not running or has no
// SOCKS port.
func (in *Instance) ProbeIPv6(ctx context.Context) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	if !in.Running() || in.SocksAddr() == "" {
		return false
	}
	dialer := egress.NewSOCKS5Dialer(in.SocksAddr())
	for _, t := range IPv6ProbeTargets {
		attemptCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		ok := in.probeIPv6One(attemptCtx, dialer, t)
		cancel()
		if !ok {
			return false
		}
	}
	return true
}

func (in *Instance) probeIPv6One(ctx context.Context, dialer *egress.SOCKS5Dialer, t IPv6ProbeTarget) bool {
	port := t.Port
	if port == "" {
		port = "443"
	}
	conn, err := dialer.DialContext(ctx, net.JoinHostPort(t.Addr, port))
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	tc := tls.Client(conn, &tls.Config{
		ServerName:         t.SNI,
		InsecureSkipVerify: true, //nolint:gosec // connectivity probe only, see ProbeIPv6
	})
	return tc.HandshakeContext(ctx) == nil
}

// InstanceProber adapts an Instance to the egress.Prober interface
// so manage.ExitStore.SetProber can probe *through* an instance
// for --check-exits. Probe dials host:port via the instance's
// SOCKS inbound; on port 443 it additionally completes a TLS
// handshake (SNI = host when host is a domain), so a SOCKS
// accept from a dead upstream cannot report UP. Other ports can
// only prove the SOCKS CONNECT succeeded — the caller should
// prefer Health/Validate for a full end-to-end verdict.
type InstanceProber struct {
	Instance *Instance
}

// NewInstanceProber returns a Prober for inst.
func NewInstanceProber(inst *Instance) *InstanceProber {
	return &InstanceProber{Instance: inst}
}

// Probe implements egress.Prober.
func (p *InstanceProber) Probe(ctx context.Context, host string, port int) egress.ProbeState {
	if p == nil || p.Instance == nil {
		return egress.ProbeUnknown
	}
	if ctx == nil {
		ctx = context.Background()
	}
	inst := p.Instance
	if !inst.Running() {
		return egress.ProbeDOWN
	}
	if inst.SocksAddr() == "" {
		return egress.ProbeUnknown
	}
	if host == "" || port < 1 || port > 65535 {
		return egress.ProbeUnknown
	}
	attemptCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	dialer := egress.NewSOCKS5Dialer(inst.SocksAddr())
	conn, err := dialer.DialContext(attemptCtx, net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		if attemptCtx.Err() != nil || ctx.Err() != nil {
			return egress.ProbeTimeout
		}
		return egress.ProbeDOWN
	}
	defer conn.Close()
	if port != 443 || net.ParseIP(host) != nil {
		return egress.ProbeUP
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	tc := tls.Client(conn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, //nolint:gosec // connectivity probe only, see ProbeIPv6
	})
	if err := tc.HandshakeContext(attemptCtx); err != nil {
		if attemptCtx.Err() != nil || ctx.Err() != nil {
			return egress.ProbeTimeout
		}
		return egress.ProbeDOWN
	}
	return egress.ProbeUP
}
