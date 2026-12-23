package egress

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// DialTimeout is the single-attempt dial budget for SOCKS5 exits
// (5gpn-next egress.DialTimeout, unchanged: next's P0 measurement
// showed a longer budget makes WhatsApp report "no internet").
//
// DIRECT uses DirectDialTimeout instead (see below): a deliberate
// deviation from next, driven by server-side measurement.
const DialTimeout = 4 * time.Second

// DirectDialTimeout is the single-attempt DIRECT dial budget.
//
// Deliberate deviation from 5gpn-next (which also uses 4s):
// server-side measurement (2026-11-28) showed the gateway's
// outbound path to small foreign networks has time-varying SYN
// loss/latency — 38.150.12.11:80 connect times spread 0.08–4.19s,
// and a lost SYN costs the kernel ~7.13s of retransmit backoff
// (tcp_syn_retries=2: 1+2+4s) before the dial fails. A 4s cap cuts
// off connections that would have succeeded, and the gateway's
// 10s outer ctx was dead letter because the 4s dialer timeout
// always fired first. 10s aligns the dialer with the outer ctx
// and covers the full kernel retransmit window. SOCKS5 stays at
// 4s: the far end, not this host's SYN path, dominates there.
const DirectDialTimeout = 10 * time.Second

// DirectDialRetryBackoff is the pause before a retried DIRECT dial
// (see DirectDialer.DialContext).
const DirectDialRetryBackoff = 500 * time.Millisecond

// directDialMaxAttempts bounds DIRECT retries: one retry, timeout
// failures only. A second SYN round rarely helps a third time, and
// unbounded retries would turn one slow target into a retry storm
// against the same network.
const directDialMaxAttempts = 2

// isDialTimeout reports whether err is a dial timeout (net.Error
// Timeout, or the "i/o timeout" text the kernel/SYN-exhaustion path
// produces).
func isDialTimeout(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	if os.IsTimeout(err) {
		return true
	}
	return strings.Contains(err.Error(), "i/o timeout")
}

// ClassifyDialError buckets a dial error for the gateway log (D20):
// bridge / socks-reply / deadline / timeout / resolve / refused / self-blocked / non-public /
// no-ipv6 / recently-dead / context / other. The next dial failure
// must be locatable from the log line alone.
func ClassifyDialError(err error) string {
	if err == nil {
		return "ok"
	}
	switch {
	case errors.Is(err, ErrBridgeConnect):
		return "bridge"
	case errors.Is(err, ErrSOCKSReply):
		return "socks-reply"
	case errors.Is(err, ErrSelfConnect):
		return "self-blocked"
	case errors.Is(err, ErrNonPublicTarget):
		return "non-public"
	case errors.Is(err, ErrNoIPv6):
		return "no-ipv6"
	case errors.Is(err, ErrRecentlyDead):
		return "recently-dead"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "resolve"
	}
	// Context expiry first: a dial killed by the caller's ctx
	// (e.g. the gateway's 10s outer budget) is a "deadline"
	// failure, distinct from a dialer/kernel timeout, even
	// though DeadlineExceeded also reports Timeout()=true.
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline"
	}
	if errors.Is(err, context.Canceled) {
		return "context"
	}
	if isDialTimeout(err) {
		return "timeout"
	}
	if strings.Contains(err.Error(), "connection refused") {
		return "refused"
	}
	return "other"
}

// sleepCtx sleeps d unless ctx ends first; false means ctx ended.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

type Dialer interface {
	DialContext(context.Context, string) (net.Conn, error)
}

// DirectDialer dials straight out from this host. Its per-attempt
// budget is DirectDialTimeout (10s); a timeout failure is retried
// once after DirectDialRetryBackoff, inside the caller's ctx.
type DirectDialer struct {
	dialer *net.Dialer
	// hasV6 is the cached local IPv6 capability (D10 fail-fast).
	hasV6 bool
	// dialOne is the single-attempt dial (default: the net.Dialer);
	// tests override it to inject timeout failures.
	dialOne func(ctx context.Context, network, addr string) (net.Conn, error)
	// lastAttempts records how many attempts the last DialContext
	// took (for the gateway dial log, D20).
	lastAttempts atomic.Int32
}

func NewDirectDialer() *DirectDialer {
	d := &DirectDialer{
		dialer: &net.Dialer{
			Timeout:        DirectDialTimeout,
			KeepAlive:      30 * time.Second,
			ControlContext: guardResolved,
		},
		hasV6: ProbeLocalIPv6(),
	}
	d.dialOne = d.dialer.DialContext
	return d
}

// HasIPv6 reports the cached local IPv6 capability this dialer
// guards IPv6 literals against.
func (d *DirectDialer) HasIPv6() bool { return d.hasV6 }

// SetHasV6 overrides the cached IPv6 capability (D50): callers
// that know prefer_ipv4 apply it here — with prefer_ipv4 on
// (the default) the dialer must fail IPv6 literals fast even when
// the host probe found a route.
func (d *DirectDialer) SetHasV6(v bool) { d.hasV6 = v }

// LastAttempts returns how many dial attempts the most recent
// DialContext call took (1 = no retry).
func (d *DirectDialer) LastAttempts() int { return int(d.lastAttempts.Load()) }

func (d *DirectDialer) DialContext(ctx context.Context, addr string) (net.Conn, error) {
	conn, err, _ := d.DialWithAttempts(ctx, addr)
	return conn, err
}

// DialWithAttempts returns the count for this call, not another concurrent dial.
func (d *DirectDialer) DialWithAttempts(ctx context.Context, addr string) (net.Conn, error, int) {
	// F7-22: the self-takeover check is unconditional — a
	// dial back into the gateway's own takeover port loops
	// forever no matter which path issued it. Only the
	// public-literal guard stays gated on PublicOnly: probes
	// and tests dialing loopback backends carry no such mark
	// and must not be refused.
	if IsSelfTakeover(addr) {
		return nil, ErrSelfConnect, 0
	}
	if IsPublicOnly(ctx) {
		if err := guardPublicLiteral(ctx, addr); err != nil {
			return nil, err, 0
		}
	}
	// D10: IPv6 literals fail fast when this host has no IPv6
	// egress, instead of waiting out a dial timeout per edge.
	// The guard applies regardless of PublicOnly: a loopback
	// probe dials IPv4, so no probe is affected.
	if err := guardIPv6(addr, d.hasV6); err != nil {
		return nil, err, 0
	}
	var lastErr error
	attempts := 0
	for attempts < directDialMaxAttempts {
		attempts++
		conn, err := d.dialOne(ctx, "tcp", addr)
		if err == nil {
			// D9 (5gpn-next): disable Nagle on the fresh
			// connection; takeover traffic is small,
			// latency-sensitive request/response pairs.
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			d.lastAttempts.Store(int32(attempts))
			return conn, nil, attempts
		}
		lastErr = err
		// Retry once, timeout failures only: a refused or
		// unresolvable target will not heal in 500ms, and
		// retrying it only doubles the load. The retry runs
		// under the caller's ctx, so a gateway dial can never
		// outlive its 10s outer budget: a first attempt that
		// burns the kernel's ~7.13s SYN window leaves ~2.5s
		// for the retry, which is enough when the path has
		// recovered (typical healthy connect: <0.1s).
		if attempts >= directDialMaxAttempts || !isDialTimeout(err) || ctx.Err() != nil {
			break
		}
		if !sleepCtx(ctx, DirectDialRetryBackoff) {
			break
		}
	}
	d.lastAttempts.Store(int32(attempts))
	return nil, lastErr, attempts
}

var ErrBridgeConnect = errors.New("connect SOCKS5 upstream")
var ErrSOCKSReply = errors.New("SOCKS5 connect failed")

type SOCKS5Dialer struct {
	upstream string
	dialer   *net.Dialer
	// hasV6 is the exit's IPv6 capability (D40, 5gpn-next
	// Socks5.hasV6): false by default (prefer_ipv4 is on unless
	// configured off), set to the ProbeSocks5IPv6 result by the
	// bridge registration path when prefer_ipv4 is off.
	// DialContext fails IPv6 literals in 0ms while false.
	hasV6 bool
	// bad records targets recently confirmed unresponsive by a
	// first-byte timeout (one cache per dialer, mirroring
	// 5gpn-next's per-exit Socks5.bad).
	bad *BadCache
}

func NewSOCKS5Dialer(upstream string) *SOCKS5Dialer {
	// D8 (5gpn-next): the SOCKS5 dialer keeps its upstream TCP
	// connection alive like DIRECT does; without it a bridge
	// that idles between CONNECTs can be torn down by a
	// middlebox and the next dial pays a fresh handshake.
	return &SOCKS5Dialer{upstream: upstream, dialer: &net.Dialer{Timeout: DialTimeout, KeepAlive: 30 * time.Second}, bad: NewBadCache()}
}

// Upstream returns the SOCKS5 upstream address this dialer
// connects to (the bridge's loopback SOCKS port).
func (s *SOCKS5Dialer) Upstream() string { return s.upstream }

// HasIPv6 reports the exit IPv6 capability DialContext guards
// IPv6 literals against (5gpn-next Socks5.HasIPv6).
func (s *SOCKS5Dialer) HasIPv6() bool { return s.hasV6 }

// SetHasV6 records the exit's probed IPv6 capability (D40/D41):
// the bridge registration path sets it to ProbeSocks5IPv6 when
// prefer_ipv4 is off. With prefer_ipv4 on (the default) it stays
// false and IPv6 literals fail fast here instead of being handed
// to the bridge.
func (s *SOCKS5Dialer) SetHasV6(v bool) { s.hasV6 = v }
func (s *SOCKS5Dialer) DialContext(ctx context.Context, target string) (net.Conn, error) {
	// F7-22: self-takeover is checked unconditionally (see
	// DirectDialer); only guardPublicLiteral stays gated.
	if IsSelfTakeover(target) {
		return nil, ErrSelfConnect
	}
	if IsPublicOnly(ctx) {
		if err := guardPublicLiteral(ctx, target); err != nil {
			return nil, err
		}
	}
	// D40 (5gpn-next Socks5.DialContext): IPv6 literals fail
	// fast when this exit has no IPv6 capability, so the client
	// falls back to IPv4 at once instead of waiting out a dial
	// through the bridge. Domain targets pass through: the
	// bridge resolves them.
	if err := guardIPv6(target, s.hasV6); err != nil {
		return nil, err
	}
	// A target recently confirmed unresponsive fails fast:
	// apps that poll several edge IPs (WhatsApp/Meta) would
	// otherwise wait out a watchdog cycle per bad address.
	if s.bad != nil && s.bad.IsBad(target) {
		return nil, fmt.Errorf("%w: %s", ErrRecentlyDead, target)
	}
	conn, err := s.dialRaw(ctx, target)
	if err != nil {
		return nil, err
	}
	// The upstream replies CONNECT success optimistically and
	// then may stall silently; the first-byte watchdog is the
	// only liveness signal. IPv6 targets get the shorter
	// budget so Happy Eyeballs can move on to IPv4 quickly.
	g := NewFirstByteGuard(conn, FirstByteTimeoutFor(target))
	g.OnTimeout = func() {
		if s.bad != nil {
			s.bad.Mark(target)
		}
	}
	g.OnFirstByte = func() {
		if s.bad != nil {
			s.bad.Clear(target)
		}
	}
	return g, nil
}

// dialRaw dials the SOCKS5 upstream and completes the CONNECT
// handshake, returning the bare tunnel without the first-byte
// watchdog. Verification probes (VerifyEgress, ProbeSocks5IPv6)
// use it directly: they carry their own deadlines and must not
// have a second timer closing the connection mid-handshake.
func (s *SOCKS5Dialer) dialRaw(ctx context.Context, target string) (net.Conn, error) {
	conn, err := s.dialer.DialContext(ctx, "tcp", s.upstream)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeConnect, err)
	}
	// D9 (5gpn-next): disable Nagle on the upstream connection.
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	// D11 (5gpn-next): bound the whole SOCKS5 handshake
	// (greeting + CONNECT) by min(now+DialTimeout, ctx deadline),
	// then clear the deadline. Without it a stalled bridge can
	// hold the handshake past the caller's ctx: the dialer's
	// Timeout only bounds the TCP connect, not the reads inside
	// socks5Connect.
	deadline := time.Now().Add(DialTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	handshakeErr := socks5Connect(conn, target)
	_ = conn.SetDeadline(time.Time{})
	if handshakeErr != nil {
		_ = conn.Close()
		return nil, handshakeErr
	}
	return conn, nil
}

func socks5Handshake(conn net.Conn) error {
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var hello [2]byte
	if _, err := io.ReadFull(conn, hello[:]); err != nil {
		return err
	}
	if hello[0] != 5 || hello[1] != 0 {
		return fmt.Errorf("SOCKS5 authentication rejected")
	}
	return nil
}

func socks5Connect(conn net.Conn, target string) error {
	if err := socks5Handshake(conn); err != nil {
		return err
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("invalid target %q: %w", target, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		// F7-24: accept a service name ("https") as the port,
		// like net.Dial does.
		port, err = net.LookupPort("tcp", portText)
	}
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid target port")
	}
	request := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			request = append(request, 1)
			request = append(request, v4...)
		} else {
			request = append(request, 4)
			request = append(request, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fmt.Errorf("target hostname too long")
		}
		request = append(request, 3, byte(len(host)))
		request = append(request, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	request = append(request, portBuf[:]...)
	if _, err := conn.Write(request); err != nil {
		return err
	}
	var reply [4]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[0] != 5 || reply[1] != 0 {
		return fmt.Errorf("%w: code %d", ErrSOCKSReply, reply[1])
	}
	var n int
	switch reply[3] {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return err
		}
		n = int(l[0])
	default:
		return fmt.Errorf("SOCKS5 invalid address type")
	}
	buf := make([]byte, n+2)
	_, err = io.ReadFull(conn, buf)
	return err
}

func validTarget(target string) bool { return strings.Contains(target, ":") }
