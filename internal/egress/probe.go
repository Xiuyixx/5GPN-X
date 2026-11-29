package egress

import (
	"context"
	"errors"
	"net"
	"strconv"
	"time"
)

// Probe states for check_exits, verbatim from exits.sh
// exit_probe_state / check_exits:
//
//	UP / DOWN / TIMEOUT / DNS_ERROR / UNKNOWN / UDP_UNTESTED
//
// check_exits prints one line per exit, "  <name>  <host:port>  <state>",
// skipping router exits. The UP/DOWN output format is unchanged.
type ProbeState string

const (
	// ProbeUP: the endpoint accepted a TCP connection.
	ProbeUP ProbeState = "UP"
	// ProbeDOWN: every resolved address refused the TCP connection.
	ProbeDOWN ProbeState = "DOWN"
	// ProbeTimeout: no attempt finished within the probe deadline.
	ProbeTimeout ProbeState = "TIMEOUT"
	// ProbeDNSError: the server hostname did not resolve. Per the
	// original comment, a resolver error is not proof that the
	// upstream node is down.
	ProbeDNSError ProbeState = "DNS_ERROR"
	// ProbeUnknown: no host/port to probe, an invalid port, or an
	// unexpected probe failure.
	ProbeUnknown ProbeState = "UNKNOWN"
	// ProbeUDPUntested: the exit speaks UDP only (hysteria,
	// hysteria2, tuic, wireguard); a TCP probe would say nothing.
	ProbeUDPUntested ProbeState = "UDP_UNTESTED"
)

// Prober is the injection point for exit health probing.
//
// The default implementation (DirectProber) is the direct endpoint
// TCP probe from exits.sh exit_reachable: resolve the node hostname
// and TCP-connect to server:port. It is deliberately only an endpoint
// check, not an authenticated tunnel test (the original preflight
// comment says exactly that).
//
// Probing *through* a running exit instance (traffic via the proxy /
// sing-box instance) is M13's job: M13 provides a Prober that dials
// through the data plane and this interface is where it plugs in.
type Prober interface {
	// Probe reports the reachability state of host:port.
	Probe(ctx context.Context, host string, port int) ProbeState
}

// DirectProber is the exits.sh exit_reachable port: DNS-resolve the
// host, then TCP-connect to each resolved address in turn.
//
//   - Overall deadline 4s (the original Python deadline), per-address
//     connect timeout 1.5s (the original per-socket timeout).
//   - DNS resolution failure -> DNS_ERROR (not DOWN).
//   - Every address refused -> DOWN.
//   - Deadline exceeded while dialing -> TIMEOUT.
//   - Invalid host/port -> UNKNOWN (the original exit code 3 maps to
//     UNKNOWN in exit_probe_state).
//
// No TLS handshake is attempted: most proxy protocols are not TLS on
// the endpoint (ss, socks5, plain http, ...), so a handshake would
// report live nodes DOWN. TLS endpoints are still TCP-reachable, which
// is what this probe measures. A TLS-aware probe, if ever wanted,
// belongs behind this same Prober interface.
type DirectProber struct {
	// Timeout is the overall probe deadline (default 4s).
	Timeout time.Duration
	// PerAttempt is the per-address connect timeout (default 1.5s).
	PerAttempt time.Duration
	// lookup resolves host; nil means net.DefaultResolver. Tests set
	// it to fake DNS failures / hangs without touching the network.
	lookup func(ctx context.Context, host string) ([]net.IPAddr, error)
}

// NewDirectProber returns a DirectProber with the original timeouts.
func NewDirectProber() *DirectProber {
	return &DirectProber{Timeout: 4 * time.Second, PerAttempt: 1500 * time.Millisecond}
}

func (p *DirectProber) resolve(ctx context.Context, host string) ([]net.IPAddr, error) {
	if p.lookup != nil {
		return p.lookup(ctx, host)
	}
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

func (p *DirectProber) Probe(ctx context.Context, host string, port int) ProbeState {
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	perAttempt := p.PerAttempt
	if perAttempt <= 0 {
		perAttempt = 1500 * time.Millisecond
	}
	if host == "" || port < 1 || port > 65535 {
		return ProbeUnknown
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ips, err := p.resolve(ctx, host)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return ProbeTimeout
		}
		return ProbeDNSError
	}
	if len(ips) == 0 {
		return ProbeDNSError
	}

	dialer := &net.Dialer{}
	for _, ip := range ips {
		if err := ctx.Err(); err != nil {
			return ProbeTimeout
		}
		remaining, ok := deadlineRemaining(ctx)
		if !ok || remaining <= 0 {
			return ProbeTimeout
		}
		attempt := perAttempt
		if remaining < attempt {
			attempt = remaining
		}
		attemptCtx, attemptCancel := context.WithTimeout(ctx, attempt)
		conn, err := dialer.DialContext(attemptCtx, "tcp", net.JoinHostPort(ip.IP.String(), strconv.Itoa(port)))
		attemptCancel()
		if err == nil {
			_ = conn.Close()
			return ProbeUP
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return ProbeTimeout
		}
		// Refused / unreachable / reset: try the next address.
	}
	return ProbeDOWN
}

func deadlineRemaining(ctx context.Context) (time.Duration, bool) {
	d, ok := ctx.Deadline()
	if !ok {
		return 0, false
	}
	return time.Until(d), true
}

// ProbeStateFor reproduces exits.sh exit_probe_state for one exit:
// UDP-only types are UDP_UNTESTED without probing, a missing host or
// port is UNKNOWN, otherwise the Prober decides. A nil prober means
// the default DirectProber.
func ProbeStateFor(ctx context.Context, exitType, host string, port int, prober Prober) ProbeState {
	if IsUDPUntestedType(exitType) {
		return ProbeUDPUntested
	}
	if host == "" || port < 1 || port > 65535 {
		return ProbeUnknown
	}
	if prober == nil {
		prober = NewDirectProber()
	}
	return prober.Probe(ctx, host, port)
}
