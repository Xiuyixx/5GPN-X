// UDP relay dialers for the QUIC takeover path (route (ii): Go owns
// ingress, sing-box is only a SOCKS5 protocol bridge).
//
// A QUIC session is relayed as raw UDP datagrams, never as a stream:
//   - Direct: resolve the sniffed domain and dial UDP straight at it.
//   - SOCKS5: UDP ASSOCIATE against the bridge, then encapsulate every
//     datagram in a SOCKS5 UDP header (RFC 1928 §7) so the bridge
//     resolves the domain and relays.
//
// Both dialers satisfy UDPDialer, and DialUDPVia is the single entry
// point the QUIC server uses after the policy decision.
package egress

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// ErrNoUDP reports that an exit cannot carry UDP (QUIC). The caller
// must abandon the takeover and let the client fall back to TCP —
// never silently drop the session, or the client waits instead of
// retrying over TCP.
var ErrNoUDP = errors.New("exit does not support UDP")

// UDPConn is the datagram relay a UDPDialer returns. It is satisfied
// by *net.UDPConn and by the SOCKS5 encapsulation wrapper.
type UDPConn interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
}

// UDPDialer dials a UDP relay for target ("host:port", usually a
// sniffed domain on port 443).
type UDPDialer interface {
	DialUDP(ctx context.Context, target string) (UDPConn, error)
}

// DialUDPVia is the single entry point for UDP relay dialing: it
// validates the target and hands it to the dialer the policy
// decision selected.
func DialUDPVia(ctx context.Context, d UDPDialer, target string) (UDPConn, error) {
	if d == nil {
		return nil, fmt.Errorf("no UDP dialer")
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil || host == "" || portText == "" {
		return nil, fmt.Errorf("invalid UDP target %q", target)
	}
	if _, err := strconv.Atoi(portText); err != nil {
		return nil, fmt.Errorf("invalid UDP target %q: %w", target, err)
	}
	return d.DialUDP(ctx, target)
}

// ---------------------------------------------------------------------------
// Direct
// ---------------------------------------------------------------------------

// DirectUDPDialer dials UDP straight at the target. Self-connect
// protection comes from the shared egress guard (guard.go): under a
// PublicOnly context the target is refused when it names the gateway
// or resolves to a gateway/loopback address, and resolved gateway
// addresses are skipped even when the dialer uses a custom resolver.
type DirectUDPDialer struct {
	dialer *net.Dialer
	// hasV6 is the cached local IPv6 capability (D10 fail-fast).
	hasV6 bool
}

// NewDirectUDPDialer returns a DirectUDPDialer using the system
// resolver and a 4s dial timeout.
func NewDirectUDPDialer() *DirectUDPDialer {
	return &DirectUDPDialer{
		// ControlContext is the post-resolve half of the
		// self-connection guard (guardResolved): with D23's
		// domain passthrough there is no pre-resolve lookup
		// anymore, so the resolved address is checked here,
		// before connect, instead.
		dialer: &net.Dialer{Timeout: DialTimeout, ControlContext: guardResolved},
		hasV6:  ProbeLocalIPv6(),
	}
}

// HasIPv6 reports the cached local IPv6 capability this dialer
// guards IPv6 literals against.
func (d *DirectUDPDialer) HasIPv6() bool { return d.hasV6 }

// SetHasV6 overrides the cached IPv6 capability (D50): callers
// that know prefer_ipv4 apply it here, as for the TCP DIRECT
// dialer.
func (d *DirectUDPDialer) SetHasV6(v bool) { d.hasV6 = v }

// udpSocketBuffer is the per-session kernel socket buffer for UDP
// relay connections.
//
// Unset, the kernel reserves net.core.{r,w}mem_default per socket
// (typically 208KB each). That memory lands in the cgroup's
// slab_unreclaimable: it ignores GOMEMLIMIT and cannot be reclaimed
// from the application side — the production OOM post-mortem (see
// 5gpn-next) was anon 222MB + slab 260MB against a 512MB cap.
// A typical QUIC datagram is ~1500 bytes, so 64KB still buffers
// ~40 datagrams per direction while cutting per-session kernel
// overhead to about a third.
const udpSocketBuffer = 64 << 10

// limitUDPBuffers tightens the kernel receive/send buffers of a
// UDP socket. A failure is not fatal: the socket just keeps the
// kernel defaults.
func limitUDPBuffers(c net.Conn) {
	uc, ok := c.(*net.UDPConn)
	if !ok {
		return
	}
	_ = uc.SetReadBuffer(udpSocketBuffer)
	_ = uc.SetWriteBuffer(udpSocketBuffer)
}

// DialUDP dials UDP straight at target (D23, 5gpn-next udp.go):
// the domain is passed through to DialContext and resolved inside
// Go, instead of a pre-resolve LookupIP loop that dialled each
// resolved IP literal in turn. The old loop cost two DNS queries
// per session under PublicOnly (checkPublicTarget's LookupIPAddr
// plus its own LookupIP) and bought almost nothing for UDP, which
// has no handshake to fail over: a dead first IP only surfaces on
// the first read timeout, long after the choice mattered. The
// post-resolve self-connection guard now runs as the dialer's
// ControlContext (guardResolved), so a domain resolving back to
// the gateway is still refused without an extra lookup.
func (d *DirectUDPDialer) DialUDP(ctx context.Context, target string) (UDPConn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("invalid UDP target %q: %w", target, err)
	}
	// F7-22: self-takeover is checked unconditionally (see
	// DirectDialer.DialContext); only guardPublicLiteral stays
	// gated on PublicOnly.
	if IsSelfTakeover(target) {
		return nil, ErrSelfConnect
	}
	if IsPublicOnly(ctx) {
		if err := guardPublicLiteral(ctx, target); err != nil {
			return nil, err
		}
	}
	// D10: IPv6 literals fail fast when this host has no IPv6
	// egress. Domain targets pass through to DNS.
	if err := guardIPv6(target, d.hasV6); err != nil {
		return nil, err
	}
	// Domain passthrough (D23): the dialer resolves host itself.
	conn, err := d.dialer.DialContext(ctx, "udp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	if uc, ok := conn.(*net.UDPConn); ok {
		limitUDPBuffers(uc)
		return uc, nil
	}
	_ = conn.Close()
	return nil, fmt.Errorf("unexpected conn type %T for UDP dial", conn)
}

// ---------------------------------------------------------------------------
// SOCKS5 (UDP ASSOCIATE)
// ---------------------------------------------------------------------------

// SOCKS5UDPDialer relays UDP through a SOCKS5 bridge (sing-box socks
// inbound) via UDP ASSOCIATE. The bridge resolves the target domain.
type SOCKS5UDPDialer struct {
	upstream string
	dialer   *net.Dialer
	// hasV6 is the exit's IPv6 capability (D40, mirroring the TCP
	// SOCKS5Dialer): false by default (prefer_ipv4 on), set from
	// the registered TCP dialer's probed value by the QUIC egress
	// path. DialUDP fails IPv6 literals in 0ms while false.
	hasV6 bool
}

// NewSOCKS5UDPDialer returns a dialer for the SOCKS5 bridge at
// upstream ("host:port").
func NewSOCKS5UDPDialer(upstream string) *SOCKS5UDPDialer {
	// D8: same KeepAlive as the TCP SOCKS5 dialer (5gpn-next).
	return &SOCKS5UDPDialer{upstream: upstream, dialer: &net.Dialer{Timeout: DialTimeout, KeepAlive: 30 * time.Second}}
}

// HasIPv6 reports the exit IPv6 capability DialUDP guards IPv6
// literals against.
func (s *SOCKS5UDPDialer) HasIPv6() bool { return s.hasV6 }

// SetHasV6 records the exit's probed IPv6 capability (D40/D41),
// normally copied from the registered TCP SOCKS5Dialer for the
// same exit so the UDP path does not probe per session.
func (s *SOCKS5UDPDialer) SetHasV6(v bool) { s.hasV6 = v }

// DialUDP performs UDP ASSOCIATE and returns a conn that encapsulates
// datagrams in SOCKS5 UDP headers addressed at target.
func (s *SOCKS5UDPDialer) DialUDP(ctx context.Context, target string) (UDPConn, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("invalid UDP target %q: %w", target, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid UDP target port in %q", target)
	}
	// F7-22: self-takeover is checked unconditionally (see
	// DirectDialer.DialContext); only guardPublicLiteral stays
	// gated on PublicOnly.
	if IsSelfTakeover(target) {
		return nil, ErrSelfConnect
	}
	if IsPublicOnly(ctx) {
		if err := guardPublicLiteral(ctx, target); err != nil {
			return nil, err
		}
	}
	// D40 (5gpn-next Socks5.DialUDP): IPv6 literals fail fast
	// when this exit has no IPv6 capability; domain targets pass
	// through to the bridge, which resolves them.
	if err := guardIPv6(target, s.hasV6); err != nil {
		return nil, err
	}
	header, err := socks5UDPHeader(host, port)
	if err != nil {
		return nil, err
	}
	tcp, err := s.dialer.DialContext(ctx, "tcp", s.upstream)
	if err != nil {
		return nil, fmt.Errorf("connect SOCKS5 upstream: %w", err)
	}
	relayAddr, err := socks5Associate(ctx, tcp, s.upstream)
	if err != nil {
		_ = tcp.Close()
		return nil, err
	}
	udp, err := s.dialer.DialContext(ctx, "udp", relayAddr.String())
	if err != nil {
		_ = tcp.Close()
		return nil, fmt.Errorf("dial SOCKS5 UDP relay %s: %w", relayAddr, err)
	}
	uc, ok := udp.(*net.UDPConn)
	if !ok {
		_ = tcp.Close()
		_ = udp.Close()
		return nil, fmt.Errorf("unexpected conn type %T for UDP dial", udp)
	}
	limitUDPBuffers(uc)
	return &socks5UDPConn{tcp: tcp, udp: uc, header: header}, nil
}

// socks5Associate runs the greeting + UDP ASSOCIATE exchange and
// returns the relay address the bridge assigned. A 0.0.0.0 relay
// address (bridges that report "any") is replaced with the upstream
// host, per RFC 1928 practice.
func socks5Associate(ctx context.Context, conn net.Conn, upstream string) (*net.UDPAddr, error) {
	// D11: bound the greeting + ASSOCIATE exchange like the TCP
	// CONNECT handshake (min(now+DialTimeout, ctx deadline)); a
	// stalled bridge must not hold the exchange open past the
	// caller's budget.
	deadline := time.Now().Add(DialTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	defer conn.SetDeadline(time.Time{})
	if err := socks5Handshake(conn); err != nil {
		return nil, err
	}
	// VER=5, CMD=3 (UDP ASSOCIATE), RSV=0, ATYP=1, 0.0.0.0:0.
	if _, err := conn.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return nil, err
	}
	var reply [4]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return nil, err
	}
	if reply[0] != 5 || reply[1] != 0 {
		return nil, fmt.Errorf("SOCKS5 UDP ASSOCIATE failed: code %d", reply[1])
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
			return nil, err
		}
		n = int(l[0])
	default:
		return nil, fmt.Errorf("SOCKS5 invalid address type %d", reply[3])
	}
	buf := make([]byte, n+2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	port := int(binary.BigEndian.Uint16(buf[n:]))
	var ip net.IP
	switch reply[3] {
	case 1, 4:
		ip = net.IP(buf[:n])
	case 3:
		// F7-26 (upstream fixRelayAddr): a relay address given
		// as a domain is resolved as that domain — only an
		// unspecified (0.0.0.0) relay falls back to the upstream
		// host below.
		domain := string(buf[:n])
		if ip = net.ParseIP(domain); ip == nil {
			addrs, err := net.DefaultResolver.LookupIP(ctx, "ip4", domain)
			if err != nil || len(addrs) == 0 {
				return nil, fmt.Errorf("SOCKS5 relay domain %q does not resolve", domain)
			}
			ip = addrs[0]
		}
	}
	if ip == nil || ip.IsUnspecified() {
		upHost, _, err := net.SplitHostPort(upstream)
		if err != nil {
			return nil, fmt.Errorf("SOCKS5 relay address is unspecified and upstream %q is invalid", upstream)
		}
		if pip := net.ParseIP(upHost); pip != nil {
			ip = pip
		} else {
			addrs, err := net.DefaultResolver.LookupIP(context.Background(), "ip4", upHost)
			if err != nil || len(addrs) == 0 {
				return nil, fmt.Errorf("SOCKS5 relay address is unspecified and upstream host %q does not resolve", upHost)
			}
			ip = addrs[0]
		}
	}
	return &net.UDPAddr{IP: ip, Port: port}, nil
}

// socks5UDPConn wraps a UDP conn to a SOCKS5 relay, adding the RFC
// 1928 UDP header (RSV/FRAG/ATYP/address/port) on Write and stripping
// it on Read. The TCP association conn is held open for the lifetime
// of the relay, as the RFC requires, and closed with the conn.
type socks5UDPConn struct {
	tcp    net.Conn
	udp    *net.UDPConn
	header []byte // immutable across concurrent writes
}

// The 16-bit UDP length includes its eight-byte header. Reserve a
// sentinel byte beyond the largest non-jumbogram to detect truncation.
const MaxUDPPayload = 65535 - 8

// RFC 1928 §7: RSV, FRAG, ATYP, domain length, domain, port.
const maxSOCKS5UDPHeader = 2 + 1 + 1 + 1 + 255 + 2

// Each operation owns its scratch space until the socket call completes.
// Keep jumbo packets out of the normal MTU-sized pool.
func udpBufferPool(size int) *sync.Pool {
	return &sync.Pool{New: func() any {
		buf := make([]byte, size)
		return &buf
	}}
}

const smallUDPBuffer = 2048

var udpSmallPool = udpBufferPool(smallUDPBuffer)
var udpLargePool = udpBufferPool(MaxUDPPayload + 1)

func udpScratch(size int) *sync.Pool {
	if size <= smallUDPBuffer {
		return udpSmallPool
	}
	return udpLargePool
}

func (c *socks5UDPConn) Write(p []byte) (int, error) {
	if len(p) > MaxUDPPayload-len(c.header) {
		return 0, io.ErrShortBuffer
	}
	size := len(c.header) + len(p)
	pool := udpScratch(size)
	buf := pool.Get().(*[]byte)
	defer pool.Put(buf)
	pkt := (*buf)[:size]
	copy(pkt, c.header)
	copy(pkt[len(c.header):], p)
	if _, err := c.udp.Write(pkt); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *socks5UDPConn) SetReadDeadline(t time.Time) error { return c.udp.SetReadDeadline(t) }

func (c *socks5UDPConn) Read(p []byte) (int, error) {
	// The QUIC pump already provides room for a complete wire datagram.
	// Strip in place rather than pinning a second 64 KiB per blocked read.
	buf := p
	if len(p) <= MaxUDPPayload {
		// Even with the longest possible header, a silently truncated
		// socket read must leave more payload than fits in p.
		pool := udpScratch(len(p) + maxSOCKS5UDPHeader + 1)
		scratch := pool.Get().(*[]byte)
		defer pool.Put(scratch)
		buf = *scratch
	}
	n, err := c.udp.Read(buf)
	if err != nil {
		return 0, err
	}
	if n > MaxUDPPayload {
		return 0, io.ErrShortBuffer
	}
	payload, err := stripSocks5UDPHeader(buf[:n])
	if err != nil {
		return 0, err
	}
	if len(payload) > len(p) {
		return 0, io.ErrShortBuffer
	}
	return copy(p, payload), nil
}

func (c *socks5UDPConn) Close() error {
	_ = c.tcp.Close()
	return c.udp.Close()
}

// socks5UDPHeader builds the per-datagram header for target host:port.
// Domains are sent as ATYP 3 so the bridge resolves them.
func socks5UDPHeader(host string, port int) ([]byte, error) {
	hdr := []byte{0, 0, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			hdr = append(hdr, 1)
			hdr = append(hdr, v4...)
		} else {
			hdr = append(hdr, 4)
			hdr = append(hdr, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("target hostname too long")
		}
		hdr = append(hdr, 3, byte(len(host)))
		hdr = append(hdr, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	hdr = append(hdr, portBuf[:]...)
	return hdr, nil
}

// stripSocks5UDPHeader removes the RFC 1928 UDP header. Fragmented
// datagrams (FRAG != 0) are rejected: QUIC never fragments at this
// layer and reassembly belongs to the QUIC stack, not the relay.
func stripSocks5UDPHeader(pkt []byte) ([]byte, error) {
	if len(pkt) < 4 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
		return nil, fmt.Errorf("invalid SOCKS5 UDP datagram")
	}
	off := 3
	if off >= len(pkt) {
		return nil, fmt.Errorf("truncated SOCKS5 UDP datagram")
	}
	switch pkt[off] {
	case 1:
		off += 1 + 4 + 2
	case 4:
		off += 1 + 16 + 2
	case 3:
		if off+1 >= len(pkt) {
			return nil, fmt.Errorf("truncated SOCKS5 UDP datagram")
		}
		off += 1 + 1 + int(pkt[off+1]) + 2
	default:
		return nil, fmt.Errorf("invalid SOCKS5 UDP address type %d", pkt[off])
	}
	if off > len(pkt) {
		return nil, fmt.Errorf("truncated SOCKS5 UDP datagram")
	}
	return pkt[off:], nil
}
