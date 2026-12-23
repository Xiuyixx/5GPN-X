// Server is the UDP :443 QUIC takeover ingress.
//
// Flow per client (keyed by client UDP address, as in the legacy
// quic-proxy):
//  1. Fast path: a known session's datagrams are written straight to
//     its relay with no lock (sync.Map load + atomic activity stamp).
//  2. New client: Initial packets are decrypted, their CRYPTO frame
//     streams accumulated, and the SNI extracted once the ClientHello
//     is complete — including ClientHellos fragmented across several
//     Initial datagrams. A Version Negotiation packet is counted and
//     dropped; an unsupported-version Initial is answered with a
//     Version Negotiation packet listing our versions.
//  3. No SNI after MaxInitialPackets datagrams: fall back to the
//     shared hint table (the client's most recent DoT-rewritten
//     domain, 30s TTL). Still nothing: drop and count, never guess.
//  4. The resolved host is policy-checked, then dialled as
//     host:443 through the selected UDP egress (Direct, or SOCKS5
//     UDP ASSOCIATE to the sing-box bridge). Handshake datagrams
//     buffered during steps 2–3 are replayed in order, then the
//     session enters the lock-free relay path.
//
// Replies are sent from the destination address the client
// originally dialled (N1): the listener records it per datagram with
// IP_PKTINFO/IPV6_PKTINFO (see pktinfo_linux.go), the handshake
// carries it into the session, and every relayed datagram and
// Version Negotiation reply is sent from it. A plain wildcard
// WriteToUDP would let the kernel pick the source from the route to
// the client (172.22.0.1), which RFC 9000 §9 clients drop.
//
// Guards, mirroring the TCP takeover: only ClientCIDRs sources are
// served; targets resolving to the gateway itself (self-connect) are
// refused; policy REJECT drops the session.
package quic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/hint"
	"github.com/Xiuyixx/5GPN-X/internal/policy"
)

// Decider resolves a sniffed domain to a routing decision.
// policy.Engine satisfies it.
type Decider interface {
	MatchContext(ctx context.Context, t policy.Target) policy.Decision
}

// Options wires the server to policy, egress and hints.
type Options struct {
	// Decider is the policy engine (nil = everything DIRECT).
	Decider Decider
	// Egress maps a policy action ("DIRECT" or an exit name) to the
	// UDP dialer for it. Nil means Direct only.
	Egress func(action string) (egress.UDPDialer, bool)
	// Hints is the shared DNS-rewrite hint table (nil = no fallback).
	Hints *hint.Store
	// Logf receives diagnostics (nil = discarded).
	Logf func(format string, args ...any)
}

// Stats is a snapshot of the server counters.
type Stats struct {
	PacketsIn          uint64
	SessionsCreated    uint64
	SessionsActive     int64
	SessionLimit       uint64
	NoSNI              uint64
	HintHit            uint64
	HintMiss           uint64
	UnsupportedVersion uint64
	VersionNegotiation uint64
	Invalid            uint64
	SelfConnect        uint64
	ClientRejected     uint64
	PolicyBlock        uint64
	PolicyError        uint64
	DialError          uint64
	RelayedToUpstream  uint64
	RelayedToClient    uint64
	Truncated          uint64 // downstream datagrams dropped rather than forwarding a prefix
}

type stats struct {
	packetsIn          atomic.Uint64
	sessionsCreated    atomic.Uint64
	sessionsActive     atomic.Int64
	sessionLimit       atomic.Uint64
	noSNI              atomic.Uint64
	hintHit            atomic.Uint64
	hintMiss           atomic.Uint64
	unsupportedVersion atomic.Uint64
	versionNegotiation atomic.Uint64
	invalid            atomic.Uint64
	selfConnect        atomic.Uint64
	clientRejected     atomic.Uint64
	policyBlock        atomic.Uint64
	policyError        atomic.Uint64
	dialError          atomic.Uint64
	relayedToUpstream  atomic.Uint64
	relayedToClient    atomic.Uint64
	truncated          atomic.Uint64
}

func (s *stats) snapshot() Stats {
	return Stats{
		PacketsIn:          s.packetsIn.Load(),
		SessionsCreated:    s.sessionsCreated.Load(),
		SessionsActive:     s.sessionsActive.Load(),
		SessionLimit:       s.sessionLimit.Load(),
		NoSNI:              s.noSNI.Load(),
		HintHit:            s.hintHit.Load(),
		HintMiss:           s.hintMiss.Load(),
		UnsupportedVersion: s.unsupportedVersion.Load(),
		VersionNegotiation: s.versionNegotiation.Load(),
		Invalid:            s.invalid.Load(),
		SelfConnect:        s.selfConnect.Load(),
		ClientRejected:     s.clientRejected.Load(),
		PolicyBlock:        s.policyBlock.Load(),
		PolicyError:        s.policyError.Load(),
		DialError:          s.dialError.Load(),
		RelayedToUpstream:  s.relayedToUpstream.Load(),
		RelayedToClient:    s.relayedToClient.Load(),
		Truncated:          s.truncated.Load(),
	}
}

// session is one relayed QUIC connection. lastActivity is an atomic
// UnixNano stamp so the fast path touches no lock. dstIP
// record the destination address the client dialled (e.g. the
// synthetic gateway IP) and the interface it arrived on, so relayed
// datagrams are sent back from that address (N1 / RFC 9000 §9); a
// nil dstIP means the destination was unknown and the reply falls
// back to a plain send.
type session struct {
	clientAddr   *net.UDPAddr
	relay        egress.UDPConn
	host         string
	dstIP        net.IP
	lastActivity atomic.Int64
	closed       atomic.Bool
}

func newSession(client *net.UDPAddr, relay egress.UDPConn, host string, dstIP net.IP) *session {
	s := &session{clientAddr: client, relay: relay, host: host, dstIP: dstIP}
	s.touch()
	return s
}

func (s *session) touch() { s.lastActivity.Store(time.Now().UnixNano()) }

func (s *session) idleFor(now time.Time) time.Duration {
	return now.Sub(time.Unix(0, s.lastActivity.Load()))
}

func (s *session) close() {
	if s.closed.CompareAndSwap(false, true) {
		_ = s.relay.Close()
	}
}

// pending is a half-open handshake: Initial datagrams received before
// an SNI (or hint) resolved the target. frames is the concatenated
// decrypted CRYPTO frame stream; packets are the raw datagrams in
// arrival order, replayed to the relay once the session exists.
// dstIP are the destination of the first Initial (the
// address the client dialled), carried into the session so replies
// go back from it (N1).
type pending struct {
	frames    []byte
	packets   [][]byte
	bytes     int // buffered datagram bytes (capped by maxPendingBytes)
	count     int
	firstSeen time.Time
	claimed   bool
	dstIP     net.IP
}

// maxPendingDatagrams / maxPendingBytes cap how much handshake data
// one unresolved session may buffer (5gpn-next values): 16
// datagrams / 32KB. A legitimate ClientHello is a few KB, so the
// cap only bites on abuse — a client spraying Initials must not
// grow memory without bound. The byte cap is deliberately below
// 16 x maxDatagram so it is a real second line of defence.
const (
	maxPendingDatagrams = 16
	maxPendingBytes     = 32 << 10
)

// Version Negotiation reply rate limit (L40): burst 5 replies
// per source, refilling at 5/min (one token per 12s); buckets
// idle for 5 minutes are evicted, and the map never holds more
// than 4096 sources (a new source past the cap gets no reply
// until an idle bucket is evicted).
const (
	vnBurst         = 5
	vnRefillSeconds = 12.0
	vnBucketIdle    = 5 * time.Minute
	maxVNBuckets    = 4096
)

type vnBucket struct {
	tokens float64
	last   time.Time
}

// allowVersionNegotiation reports whether the server may answer
// one more unsupported-version Initial from clientAddr with a
// Version Negotiation packet.
func (s *Server) allowVersionNegotiation(clientAddr *net.UDPAddr) bool {
	key := clientAddr.String()
	now := time.Now()
	s.vnMu.Lock()
	defer s.vnMu.Unlock()
	if s.vnBuckets == nil {
		s.vnBuckets = map[string]*vnBucket{}
	}
	b, ok := s.vnBuckets[key]
	if !ok {
		if len(s.vnBuckets) >= maxVNBuckets {
			for k, v := range s.vnBuckets {
				if now.Sub(v.last) > vnBucketIdle {
					delete(s.vnBuckets, k)
				}
			}
			if len(s.vnBuckets) >= maxVNBuckets {
				return false
			}
		}
		b = &vnBucket{tokens: vnBurst, last: now}
		s.vnBuckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() / vnRefillSeconds
	if b.tokens > vnBurst {
		b.tokens = vnBurst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// udpConn is the minimal listener surface the server needs, so tests
// can inject a recording fake. WriteToUDPFrom sends from src (the
// destination the client dialled, as reported by the pktinfo read
// path); a nil src is a plain send.
type udpConn interface {
	WriteToUDPFrom(b []byte, addr *net.UDPAddr, src net.IP) (int, error)
	Close() error
}

// Server is a QUIC takeover listener.
type Server struct {
	cfg   Config
	opts  Options
	cidrs []*net.IPNet

	conn udpConn

	// boundAddr is the listen address Serve bound (atomic.Value of
	// string: Addr is read from other goroutines while Serve is
	// still running).
	boundAddr atomic.Value

	sessions sync.Map // key client addr string -> *session
	// sessMu serialises session creation so the MaxSessions cap is
	// exact; the relay fast path never takes it.
	sessMu sync.Mutex

	pendMu  sync.Mutex
	pending map[string]*pending

	// vnMu/vnBuckets is the per-source token bucket for Version
	// Negotiation replies (L40): a VN reply is smaller than the
	// Initial that triggers it, so there is no amplification,
	// but an attacker spraying unsupported-version Initials
	// from one address could still make the server answer
	// forever. Burst 5, refill 5/min; the map is bounded and
	// idle buckets are evicted, so it cannot grow without bound.
	vnMu      sync.Mutex
	vnBuckets map[string]*vnBucket

	stats stats
	done  chan struct{}

	// serveCtx is the ctx Serve runs under (nil outside Serve,
	// e.g. in tests that call handlePacket directly): establish
	// and policy decisions derive from it so a shutdown cancels
	// in-flight dials (F7-19).
	serveCtx context.Context
}

// New builds a Server. cfg is defaulted first; callers that only
// need Listen get the 512-session / 90s-idle defaults.
func New(cfg Config, opts Options) (*Server, error) {
	cfg = cfg.WithDefaults()
	if err := cfg.ValidateServer(); err != nil {
		return nil, err
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	if cfg.GatewayIP != "" {
		// Layer 1 of the shared self-connect guard (see
		// internal/egress/guard.go): register our own address so
		// egress dials can refuse targets that loop back here.
		egress.SetGatewayIP(net.ParseIP(cfg.GatewayIP))
	}
	return &Server{
		cfg:     cfg,
		opts:    opts,
		cidrs:   cfg.parseClientCIDRs(),
		pending: map[string]*pending{},
		done:    make(chan struct{}),
	}, nil
}

// Stats returns a snapshot of the counters.
func (s *Server) Stats() Stats { return s.stats.snapshot() }

// Addr returns the bound UDP listen address ("" before Serve binds).
// The address is stored atomically at bind time: Serve assigns
// s.conn on its own goroutine, so Addr must not read it.
func (s *Server) Addr() string {
	if v := s.boundAddr.Load(); v != nil {
		return v.(string)
	}
	return ""
}

// Sessions returns the number of live sessions.
func (s *Server) Sessions() int { return int(s.stats.sessionsActive.Load()) }

// Serve listens on cfg.Listen and relays until ctx ends.
func (s *Server) Serve(ctx context.Context) error {
	s.serveCtx = ctx
	addr, err := net.ResolveUDPAddr("udp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("resolve QUIC listen %q: %w", s.cfg.Listen, err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("listen QUIC %q: %w", s.cfg.Listen, err)
	}
	s.boundAddr.Store(conn.LocalAddr().String())
	// Enable destination-address reporting on the wildcard socket
	// (N1): without it replies go out with a kernel-chosen source
	// the client drops. Fail the listener rather than serve broken
	// QUIC silently.
	pc, err := newPktinfoConn(conn)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("listen QUIC %q: %w", s.cfg.Listen, err)
	}
	s.conn = pc
	defer pc.Close()
	go s.janitorLoop(ctx)

	buf := make([]byte, 65535)
	for {
		_ = pc.SetReadDeadline(time.Now().Add(time.Second))
		n, clientAddr, dstIP, err := pc.ReadFromUDPWithDst(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-s.done:
					return nil
				default:
					continue
				}
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
				s.opts.Logf("quic: read error: %v", err)
				continue
			}
		}
		s.handlePacket(buf[:n], clientAddr, dstIP)
	}
}

// Close stops the server (Serve returns after the next read timeout).
func (s *Server) Close() {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	if s.conn != nil {
		_ = s.conn.Close()
	}
}

// janitorLoop periodically drops idle sessions and stale handshakes.
func (s *Server) janitorLoop(ctx context.Context) {
	interval := s.cfg.IdleTimeout / 3
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.done:
			return
		case now := <-ticker.C:
			s.cleanup(now)
		}
	}
}

// cleanup drops sessions idle longer than IdleTimeout and handshakes
// older than PendingTimeout. It is exported for tests via the
// same-package helper; production calls it from janitorLoop.
func (s *Server) cleanup(now time.Time) {
	s.sessions.Range(func(key, value any) bool {
		sess := value.(*session)
		if sess.idleFor(now) > s.cfg.IdleTimeout {
			s.removeSession(key.(string), sess)
		}
		return true
	})
	s.pendMu.Lock()
	for key, p := range s.pending {
		if now.Sub(p.firstSeen) > s.cfg.PendingTimeout {
			delete(s.pending, key)
		}
	}
	s.pendMu.Unlock()
}

func (s *Server) removeSession(key string, sess *session) {
	if !s.sessions.CompareAndDelete(key, sess) {
		return
	}
	sess.close()
	s.stats.sessionsActive.Add(-1)
}

// handlePacket is the per-datagram entry point (also the unit-test
// seam: tests call it directly with a fake conn/dialer). dstIP is
// the destination address the datagram was sent to (nil when
// unknown); it is threaded into the pending handshake and the
// session so replies go back from it (N1).
func (s *Server) handlePacket(data []byte, clientAddr *net.UDPAddr, dstIP net.IP) {
	s.stats.packetsIn.Add(1)
	key := clientAddr.String()

	// Fast path: established session, no locks.
	if v, ok := s.sessions.Load(key); ok {
		sess := v.(*session)
		if sess.closed.Load() {
			return
		}
		sess.touch()
		if _, err := sess.relay.Write(data); err != nil {
			s.removeSession(key, sess)
			return
		}
		s.stats.relayedToUpstream.Add(1)
		return
	}

	if !s.clientAllowed(clientAddr.IP) {
		s.stats.clientRejected.Add(1)
		return
	}

	switch ClassifyPacket(data) {
	case KindVersionNegotiation:
		s.stats.versionNegotiation.Add(1)
		return
	case KindUnsupportedVersion:
		s.sendVersionNegotiation(data, clientAddr, dstIP)
		s.stats.unsupportedVersion.Add(1)
		return
	case KindInitial:
		// proceed below
	default:
		s.stats.invalid.Add(1)
		return
	}

	frames, ok := DecryptInitial(data)
	if !ok {
		s.stats.invalid.Add(1)
		return
	}

	// Accumulate the CRYPTO stream for this client and try the SNI.
	s.pendMu.Lock()
	p, exists := s.pending[key]
	if !exists {
		// F7-17: check the session cap BEFORE creating a pending
		// handshake — a full server drops the datagram instead
		// of buffering a handshake it can never serve (and
		// never dials for it). The establish-time check stays
		// as a second line of defence.
		if int(s.stats.sessionsActive.Load())+len(s.pending) >= s.cfg.MaxSessions {
			s.pendMu.Unlock()
			s.stats.sessionLimit.Add(1)
			return
		}
		p = &pending{firstSeen: time.Now(), dstIP: dstIP}
		s.pending[key] = p
	}
	if p.claimed {
		// F7-13: a resolver is already dialling for this client;
		// a retransmitted Initial is buffered, not discarded,
		// and replayed with the rest once the session exists
		// (establish drains the claimed pending before it
		// publishes the session).
		pkt := append([]byte(nil), data...)
		if len(p.packets) < maxPendingDatagrams && p.bytes+len(pkt) <= maxPendingBytes {
			p.packets = append(p.packets, pkt)
			p.bytes += len(pkt)
		}
		s.pendMu.Unlock()
		return
	}
	p.frames = append(p.frames, frames...)
	pkt := append([]byte(nil), data...)
	if len(p.packets) < maxPendingDatagrams && p.bytes+len(pkt) <= maxPendingBytes {
		p.packets = append(p.packets, pkt)
		p.bytes += len(pkt)
	}
	// count keeps counting received Initials even when the
	// buffer is full: it gates the hint fallback, not the
	// buffer. A capped handshake replays short and the client
	// retransmits its Initials.
	p.count++
	count := p.count
	framesCopy := append([]byte(nil), p.frames...)
	s.pendMu.Unlock()

	host, ok, sniErr := SNIfromCryptoFramesErr(framesCopy)
	if !ok {
		// F7-14: a complete ClientHello without SNI (ErrNoSNI)
		// consults the hint table at once, like a ClientHello
		// that exhausted MaxInitialPackets — it must not wait
		// for 8 retransmits first. An incomplete hello keeps
		// waiting for more packets.
		if (sniErr != nil && errors.Is(sniErr, ErrNoSNI)) || count >= s.cfg.MaxInitialPackets {
			host, ok = s.hintLookup(clientAddr.IP)
			if ok {
				s.stats.hintHit.Add(1)
			} else {
				s.stats.hintMiss.Add(1)
				s.stats.noSNI.Add(1)
				s.dropPending(key)
				return
			}
		} else {
			return // wait for the rest of the ClientHello
		}
	}

	// Claim the handshake so a retransmit cannot start a second dial.
	packets, dstIP := s.claimPending(key)
	if packets == nil {
		return
	}
	go s.establish(key, clientAddr, host, packets, dstIP)
}

func (s *Server) dropPending(key string) {
	s.pendMu.Lock()
	delete(s.pending, key)
	s.pendMu.Unlock()
}

// claimPending marks the handshake claimed and returns a snapshot
// of its buffered datagrams plus the dialled destination. The
// entry stays in the map while the dial runs (F7-13): retransmits
// arriving in the meantime are buffered into it, and establish
// drains them before publishing the session. establish drops the
// entry when it finishes (success or failure) so a failed dial
// lets the next retransmit start a fresh attempt.
func (s *Server) claimPending(key string) ([][]byte, net.IP) {
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	p, ok := s.pending[key]
	if !ok || p.claimed {
		return nil, nil
	}
	p.claimed = true
	out := append([][]byte(nil), p.packets...)
	p.packets = nil
	p.bytes = 0
	return out, p.dstIP
}

// drainClaimed returns the datagrams buffered into a claimed
// pending handshake since claimPending snapshotted it (F7-13
// retransmits), clearing the buffer. Nil when there is no claimed
// entry for key.
func (s *Server) drainClaimed(key string) [][]byte {
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	p, ok := s.pending[key]
	if !ok || !p.claimed {
		return nil
	}
	out := p.packets
	p.packets = nil
	p.bytes = 0
	return out
}

func (s *Server) hintLookup(client net.IP) (string, bool) {
	if s.opts.Hints == nil {
		return "", false
	}
	return s.opts.Hints.Lookup(client)
}

// serverCtx returns the Serve ctx, or Background outside Serve.
func (s *Server) serverCtx() context.Context {
	if s.serveCtx != nil {
		return s.serveCtx
	}
	return context.Background()
}

// listenPort returns the UDP port this server listens on (443 when
// the listen address does not parse): QUIC dials the same port the
// client connected to (F7-19, upstream connect uses sc.port).
func (s *Server) listenPort() int {
	_, portStr, err := net.SplitHostPort(s.cfg.Listen)
	if err != nil {
		return 443
	}
	if p, err := strconv.Atoi(portStr); err == nil && p > 0 && p <= 65535 {
		return p
	}
	return 443
}

func (s *Server) clientAllowed(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range s.cidrs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// isSelf reports whether host names the gateway itself: an IP
// literal equal to the gateway IP or a loopback address. Domain
// targets are guarded again at dial time by the egress guard (a
// domain resolving back to the gateway must not loop into our own
// takeover ports); the gateway-IP part delegates to the shared
// egress.IsSelfTakeover so there is one definition of "self".
func (s *Server) isSelf(host string) bool {
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return egress.IsSelfTakeover(net.JoinHostPort(host, "443"))
}

// sendVersionNegotiation answers an unsupported-version Initial with
// a Version Negotiation packet listing our versions (RFC 9000 §6.1).
// F7-16: datagrams shorter than 1200 bytes get no reply (RFC 9000
// §14.1 minimum Initial size — answering short packets invites
// amplification), and the connection IDs are swapped: the reply's
// DCID is the client's SCID, its SCID the client's DCID.
func (s *Server) sendVersionNegotiation(data []byte, clientAddr *net.UDPAddr, dstIP net.IP) {
	if s.conn == nil || len(data) < minInitialDatagram {
		return
	}
	if !s.allowVersionNegotiation(clientAddr) {
		return
	}
	_, dcid, scid, ok := ParseLongHeader(data)
	if !ok {
		return
	}
	reply := BuildVersionNegotiation(scid, dcid, SupportedVersions)
	_, _ = s.conn.WriteToUDPFrom(reply, clientAddr, dstIP)
}

// establish dials the relay for a resolved host and installs the
// session, replaying the buffered handshake datagrams in order.
//
// F7-12: the session is published to the fast path only AFTER the
// buffered datagrams have been replayed — until then new datagrams
// keep buffering in the claimed pending entry, so nothing can
// overtake the original Initials and arrive out of order at the
// real server.
func (s *Server) establish(key string, clientAddr *net.UDPAddr, host string, buffered [][]byte, dstIP net.IP) {
	defer s.dropPending(key)
	if s.isSelf(host) {
		s.stats.selfConnect.Add(1)
		s.opts.Logf("quic: self-connect target %q from %s dropped", host, key)
		return
	}
	action := egress.Direct
	if s.opts.Decider != nil {
		// MatchContext, not Match: see internal/ingress/gateway.go.
		dec := s.opts.Decider.MatchContext(s.serverCtx(), policy.TargetFromHostPort(host, s.listenPort()))
		if dec.Err != nil {
			s.stats.policyError.Add(1)
			s.opts.Logf("quic: policy error for %q: %v", host, dec.Err)
			return
		}
		if dec.Action == string(policy.ActionBlock) || dec.Action == "block" {
			s.stats.policyBlock.Add(1)
			return
		}
		// P1: a bare proxy decision routes through its egress
		// (DIRECT stays direct); a named exit routes through
		// that exit.
		if dec.IsProxy() {
			action = dec.EgressName()
			if action == "" {
				action = egress.Direct
			}
		} else if dec.Action != "" {
			action = dec.Action
		}
	}
	dialer, ok := s.egressFor(action)
	if !ok {
		// Unknown exit (or an exit with no UDP dialer): abandon
		// the takeover (egress.ErrNoUDP) instead of dropping
		// the session silently. No session is installed, so a
		// retransmitted Initial simply retries and fails the
		// same way until the client gives up on QUIC and falls
		// back to TCP on its own; nothing is left half-open to
		// swallow its packets. The failure is counted and
		// logged rather than vanishing.
		s.stats.dialError.Add(1)
		s.opts.Logf("quic: no UDP dialer for action %q (unknown exit); abandoning takeover, client falls back to TCP", action)
		return
	}
	// F7-19: dial the listen port (not a hard-coded 443) under
	// the server ctx (not Background), so a shutdown cancels an
	// in-flight QUIC dial.
	target := net.JoinHostPort(host, strconv.Itoa(s.listenPort()))
	// D22 (5gpn-next quicfwd.go:412): 4s, was 5s.
	ctx, cancel := context.WithTimeout(egress.PublicOnly(s.serverCtx()), 4*time.Second)
	relay, err := egress.DialUDPVia(ctx, dialer, target)
	cancel()
	if err != nil {
		if errors.Is(err, egress.ErrNoUDP) {
			// The exit cannot carry UDP: same abandon path.
			s.stats.dialError.Add(1)
			s.opts.Logf("quic: dial %s via %s: %v; abandoning takeover, client falls back to TCP", target, action, err)
			return
		}
		s.stats.dialError.Add(1)
		s.opts.Logf("quic: dial %s via %s: %v", target, action, err)
		return
	}

	// Replay the buffered handshake BEFORE publishing the
	// session, then drain any retransmits that arrived during
	// the dial and replay those too.
	replay := func(pkts [][]byte) bool {
		for _, pkt := range pkts {
			if _, err := relay.Write(pkt); err != nil {
				return false
			}
			s.stats.relayedToUpstream.Add(uint64(1))
		}
		return true
	}
	if !replay(buffered) {
		_ = relay.Close()
		return
	}
	if extra := s.drainClaimed(key); len(extra) > 0 {
		if !replay(extra) {
			_ = relay.Close()
			return
		}
	}

	s.sessMu.Lock()
	if s.stats.sessionsActive.Load() >= int64(s.cfg.MaxSessions) {
		s.sessMu.Unlock()
		_ = relay.Close()
		s.stats.sessionLimit.Add(1)
		s.opts.Logf("quic: session limit %d reached, dropping %s", s.cfg.MaxSessions, key)
		return
	}
	if _, exists := s.sessions.Load(key); exists {
		s.sessMu.Unlock()
		_ = relay.Close()
		return
	}
	sess := newSession(clientAddr, relay, host, dstIP)
	s.sessions.Store(key, sess)
	s.stats.sessionsActive.Add(1)
	s.stats.sessionsCreated.Add(1)
	s.sessMu.Unlock()

	go s.relayLoop(sess, key)
}

// egressFor resolves an action to a UDP dialer: the caller's Egress
// hook first, otherwise Direct only.
func (s *Server) egressFor(action string) (egress.UDPDialer, bool) {
	if s.opts.Egress != nil {
		if d, ok := s.opts.Egress(action); ok {
			return d, true
		}
	}
	if action == egress.Direct {
		// The gateway IP was registered with the shared guard in
		// New; establish() dials under a PublicOnly context, so
		// the guard applies here without per-dialer state.
		return egress.NewDirectUDPDialer(), true
	}
	return nil, false
}

// relayLoop copies relay -> client until the relay errors or the
// session is removed.
//
// F7-18 (upstream pump): the read buffer comes from a pool instead
// of one 64KB allocation per session, and every round sets a read
// deadline of IdleTimeout — an idle session ends itself on the
// deadline instead of waiting for the janitor to close the relay.
func (s *Server) relayLoop(sess *session, key string) {
	buf := relayBufPool.Get().(*[]byte)
	defer relayBufPool.Put(buf)
	for {
		if rc, ok := sess.relay.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = rc.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		}
		n, err := sess.relay.Read(*buf)
		// Plain UDP reads can silently fill the buffer; SOCKS5 reports
		// overflow explicitly after removing its variable-length header.
		if errors.Is(err, io.ErrShortBuffer) || (err == nil && n >= len(*buf)) {
			s.stats.truncated.Add(1)
			continue
		}
		if err != nil {
			// A read timeout only proves downstream silence. Client
			// datagrams may have refreshed the session during Read.
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && !sess.closed.Load() && sess.idleFor(time.Now()) < s.cfg.IdleTimeout {
				continue
			}
			s.removeSession(key, sess)
			return
		}
		sess.touch()
		if s.conn == nil {
			s.removeSession(key, sess)
			return
		}
		if _, err := s.conn.WriteToUDPFrom((*buf)[:n], sess.clientAddr, sess.dstIP); err != nil {
			s.removeSession(key, sess)
			return
		}
		s.stats.relayedToClient.Add(1)
	}
}

// One full wire buffer per live pump (32 MiB at the default 512 sessions),
// shared with SOCKS5 decapsulation. A full read is necessarily oversized:
// the UDP length field includes the 8-byte UDP header.
var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, egress.MaxUDPPayload+1)
		return &b
	},
}
