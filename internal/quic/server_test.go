package quic

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/hint"
	"github.com/Xiuyixx/5GPN-X/internal/policy"
)

// fakeListenerConn records packets the server sends to clients
// (Version Negotiation replies, relayed datagrams) and the source
// address each was sent from (N1).
type fakeListenerConn struct {
	mu     sync.Mutex
	sent   [][]byte
	to     []*net.UDPAddr
	src    []net.IP
	closed bool
}

func (f *fakeListenerConn) WriteToUDPFrom(b []byte, addr *net.UDPAddr, src net.IP) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, append([]byte(nil), b...))
	f.to = append(f.to, addr)
	f.src = append(f.src, append(net.IP(nil), src...))
	return len(b), nil
}

func (f *fakeListenerConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeListenerConn) sentCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

// sentSrc returns the source address recorded for the i-th send
// (nil when the server sent without one).
func (f *fakeListenerConn) sentSrc(i int) net.IP {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.src[i]
}

// fakeRelay is a UDPConn whose inbound side the test drives.
type fakeRelay struct {
	mu      sync.Mutex
	writes  [][]byte
	inbound chan []byte
	done    chan struct{}
	closed  bool
}

func newFakeRelay() *fakeRelay {
	return &fakeRelay{inbound: make(chan []byte, 16), done: make(chan struct{})}
}

func (f *fakeRelay) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, fmt.Errorf("relay closed")
	}
	f.writes = append(f.writes, append([]byte(nil), p...))
	return len(p), nil
}

func (f *fakeRelay) Read(p []byte) (int, error) {
	select {
	case b := <-f.inbound:
		return copy(p, b), nil
	case <-f.done:
		return 0, fmt.Errorf("relay closed")
	}
}

func (f *fakeRelay) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		close(f.done)
	}
	return nil
}

func (f *fakeRelay) writeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.writes)
}

func (f *fakeRelay) writeList() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.writes...)
}

// fakeUDPDialer hands out a fresh fakeRelay per dial and records targets.
type fakeUDPDialer struct {
	mu      sync.Mutex
	targets []string
	relays  []*fakeRelay
	err     error
}

func (d *fakeUDPDialer) DialUDP(ctx context.Context, target string) (egress.UDPConn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.targets = append(d.targets, target)
	if d.err != nil {
		return nil, d.err
	}
	r := newFakeRelay()
	d.relays = append(d.relays, r)
	return r, nil
}

func (d *fakeUDPDialer) lastRelay() *fakeRelay {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.relays) == 0 {
		return nil
	}
	return d.relays[len(d.relays)-1]
}

type fakeDecider struct {
	fn func(host string) policy.Decision
}

func (d fakeDecider) MatchContext(_ context.Context, t policy.Target) policy.Decision {
	if d.fn != nil {
		return d.fn(t.Host)
	}
	return policy.Decision{Action: "DIRECT"}
}

func newTestServer(t *testing.T, cfg Config, opts Options) (*Server, *fakeListenerConn, *fakeUDPDialer) {
	t.Helper()
	if cfg.Listen == "" {
		cfg.Listen = ":443"
	}
	dialer := &fakeUDPDialer{}
	if opts.Egress == nil {
		opts.Egress = func(action string) (egress.UDPDialer, bool) { return dialer, true }
	}
	s, err := New(cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	lc := &fakeListenerConn{}
	s.conn = lc
	return s, lc, dialer
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func clientAddr(port int) *net.UDPAddr {
	return &net.UDPAddr{IP: net.ParseIP("172.22.0.10"), Port: port}
}

// fullHelloPacket builds one Initial datagram carrying the whole
// synthetic ClientHello for api.example.test.
func fullHelloPacket(t *testing.T) []byte {
	t.Helper()
	hello := testHello()
	return testInitial(t, quicVersion1, string(v1Salt()), append(cryptoFrame(0, hello), 1))
}

// pingInitial builds an Initial datagram with no CRYPTO frames.
func pingInitial(t *testing.T) []byte {
	t.Helper()
	return testInitial(t, quicVersion1, string(v1Salt()), []byte{1, 1, 1})
}

func TestFragmentedClientHelloAcrossInitialPackets(t *testing.T) {
	s, _, dialer := newTestServer(t, Config{}, Options{})
	client := clientAddr(50001)
	hello := testHello()
	// Split the hello into three CRYPTO fragments, out of order.
	parts := [][]byte{
		cryptoFrame(30, hello[30:]),
		cryptoFrame(0, hello[:12]),
		cryptoFrame(12, hello[12:30]),
	}
	var packets [][]byte
	for _, part := range parts {
		packets = append(packets, testInitial(t, quicVersion1, string(v1Salt()), part))
	}
	for i, pkt := range packets[:2] {
		s.handlePacket(pkt, client, nil)
		if got := s.Sessions(); got != 0 {
			t.Fatalf("session created after partial fragment %d", i)
		}
	}
	s.handlePacket(packets[2], client, nil)
	waitFor(t, "session", func() bool { return s.Sessions() == 1 })
	relay := dialer.lastRelay()
	if relay == nil {
		t.Fatal("no relay dialled")
	}
	if got := relay.writeCount(); got != 3 {
		t.Fatalf("relay got %d buffered datagrams, want 3", got)
	}
	// Buffered handshake datagrams are replayed in arrival order.
	for i, w := range relay.writeList() {
		if len(w) != len(packets[i]) {
			t.Fatalf("buffered packet %d length %d, want %d", i, len(w), len(packets[i]))
		}
		for j := range w {
			if w[j] != packets[i][j] {
				t.Fatalf("buffered packet %d byte %d differs", i, j)
			}
		}
	}
	dialer.mu.Lock()
	target := ""
	if len(dialer.targets) > 0 {
		target = dialer.targets[0]
	}
	dialer.mu.Unlock()
	if target != "api.example.test:443" {
		t.Fatalf("dial target = %q, want api.example.test:443", target)
	}
}

func TestFullHelloCreatesSessionAndFastPathRelays(t *testing.T) {
	s, lc, dialer := newTestServer(t, Config{}, Options{})
	client := clientAddr(50002)
	s.handlePacket(fullHelloPacket(t), client, nil)
	waitFor(t, "session", func() bool { return s.Sessions() == 1 })
	relay := dialer.lastRelay()
	if relay.writeCount() != 1 {
		t.Fatalf("relay got %d writes, want 1 (the Initial)", relay.writeCount())
	}
	// A later datagram (e.g. a short-header packet) takes the fast path.
	s.handlePacket([]byte{0x40, 9, 9, 9}, client, nil)
	waitFor(t, "fast-path write", func() bool { return relay.writeCount() == 2 })
	if got := s.Stats().RelayedToUpstream; got != 2 {
		t.Fatalf("RelayedToUpstream = %d, want 2", got)
	}
	// Relay -> client direction.
	relay.inbound <- []byte{0x40, 7, 7, 7}
	waitFor(t, "relay to client", func() bool { return lc.sentCount() == 1 })
	if got := s.Stats().RelayedToClient; got != 1 {
		t.Fatalf("RelayedToClient = %d, want 1", got)
	}
}

func TestHintFallbackAfterMaxInitialPackets(t *testing.T) {
	hints := hint.NewStore(0)
	hints.Add(net.ParseIP("172.22.0.10"), "hint.example.test")
	s, _, dialer := newTestServer(t, Config{}, Options{Hints: hints})
	client := clientAddr(50003)
	for i := 0; i < DefaultMaxInitialPackets-1; i++ {
		s.handlePacket(pingInitial(t), client, nil)
		if got := s.Sessions(); got != 0 {
			t.Fatalf("session created after %d no-SNI packets", i+1)
		}
	}
	s.handlePacket(pingInitial(t), client, nil)
	waitFor(t, "hint session", func() bool { return s.Sessions() == 1 })
	dialer.mu.Lock()
	target := dialer.targets[0]
	dialer.mu.Unlock()
	if target != "hint.example.test:443" {
		t.Fatalf("dial target = %q, want hint.example.test:443", target)
	}
	st := s.Stats()
	if st.HintHit != 1 || st.HintMiss != 0 {
		t.Fatalf("hint stats: hit=%d miss=%d", st.HintHit, st.HintMiss)
	}
}

func TestNoSNIWithoutHintDropsAndCounts(t *testing.T) {
	s, _, _ := newTestServer(t, Config{}, Options{})
	client := clientAddr(50004)
	for i := 0; i < DefaultMaxInitialPackets; i++ {
		s.handlePacket(pingInitial(t), client, nil)
	}
	if got := s.Sessions(); got != 0 {
		t.Fatalf("session created without SNI or hint")
	}
	st := s.Stats()
	if st.NoSNI != 1 || st.HintMiss != 1 {
		t.Fatalf("stats: NoSNI=%d HintMiss=%d, want 1/1", st.NoSNI, st.HintMiss)
	}
	// The stale handshake is gone: a fresh Initial starts over.
	s.pendMu.Lock()
	pending := len(s.pending)
	s.pendMu.Unlock()
	if pending != 0 {
		t.Fatalf("pending handshakes = %d, want 0", pending)
	}
}

type scriptedRelay struct {
	*fakeRelay
	readErr func() error
}

func (r *scriptedRelay) Read([]byte) (int, error) { return 0, r.readErr() }

func TestRelayLoopReadError(t *testing.T) {
	for _, tc := range []struct {
		name      string
		upload    bool
		err       error
		wantReads int
	}{
		{"upload keeps session alive", true, os.ErrDeadlineExceeded, 2},
		{"idle timeout", false, os.ErrDeadlineExceeded, 1},
		{"real error despite upload", true, net.ErrClosed, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := newTestServer(t, Config{IdleTimeout: time.Minute}, Options{})
			client := clientAddr(50005)
			key := client.String()
			relay := &scriptedRelay{fakeRelay: newFakeRelay()}
			sess := newSession(client, relay, "example.test", nil)
			sess.lastActivity.Store(time.Now().Add(-2 * time.Minute).UnixNano())
			s.sessions.Store(key, sess)
			s.stats.sessionsActive.Add(1)
			reads := 0
			relay.readErr = func() error {
				reads++
				if reads > 1 {
					if reads > tc.wantReads || relay.closed || s.Sessions() != 1 {
						t.Fatal("unexpected retry or session already removed")
					}
					return net.ErrClosed
				}
				// Simulate a client datagram arriving while the relay read blocks.
				if tc.upload {
					s.handlePacket([]byte{1}, client, nil)
				}
				return tc.err
			}
			s.relayLoop(sess, key)
			if reads != tc.wantReads {
				t.Fatalf("reads = %d, want %d", reads, tc.wantReads)
			}
			if !relay.closed || s.Sessions() != 0 {
				t.Fatal("terminal read error did not reclaim session")
			}
		})
	}
}

func TestSessionIdleTimeoutCleanup(t *testing.T) {
	cfg := Config{IdleTimeout: 90 * time.Second}
	s, _, dialer := newTestServer(t, cfg, Options{})
	client := clientAddr(50005)
	s.handlePacket(fullHelloPacket(t), client, nil)
	waitFor(t, "session", func() bool { return s.Sessions() == 1 })
	relay := dialer.lastRelay()
	v, ok := s.sessions.Load(client.String())
	if !ok {
		t.Fatal("session not in table")
	}
	v.(*session).lastActivity.Store(time.Now().Add(-3 * time.Minute).UnixNano())
	s.cleanup(time.Now())
	if got := s.Sessions(); got != 0 {
		t.Fatalf("Sessions() = %d after cleanup, want 0", got)
	}
	if !relay.closed {
		t.Fatal("idle session relay was not closed")
	}
	// A fresh session for the same client still works afterwards.
	s.handlePacket(fullHelloPacket(t), client, nil)
	waitFor(t, "recreated session", func() bool { return s.Sessions() == 1 })
}

func TestPendingHandshakeExpiry(t *testing.T) {
	cfg := Config{PendingTimeout: time.Second}
	s, _, _ := newTestServer(t, cfg, Options{})
	s.handlePacket(pingInitial(t), clientAddr(50006), nil)
	s.pendMu.Lock()
	if len(s.pending) != 1 {
		t.Fatalf("pending = %d, want 1", len(s.pending))
	}
	s.pendMu.Unlock()
	s.cleanup(time.Now().Add(2 * time.Second))
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	if len(s.pending) != 0 {
		t.Fatal("stale pending handshake was not cleaned up")
	}
}

func TestMaxSessionsCap(t *testing.T) {
	cfg := Config{MaxSessions: 2}
	s, _, _ := newTestServer(t, cfg, Options{})
	for i := 0; i < 3; i++ {
		s.handlePacket(fullHelloPacket(t), clientAddr(50100+i), nil)
	}
	waitFor(t, "two sessions", func() bool { return s.Sessions() == 2 })
	// The third establish must be rejected, not queued.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s.Stats().SessionLimit == 1 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("SessionLimit = %d, want 1 (sessions=%d)", s.Stats().SessionLimit, s.Sessions())
}

func TestClientCIDRRejected(t *testing.T) {
	s, _, _ := newTestServer(t, Config{}, Options{})
	outsider := &net.UDPAddr{IP: net.ParseIP("10.1.2.3"), Port: 50007}
	s.handlePacket(fullHelloPacket(t), outsider, nil)
	time.Sleep(100 * time.Millisecond)
	if got := s.Sessions(); got != 0 {
		t.Fatalf("session created for outside client")
	}
	if got := s.Stats().ClientRejected; got != 1 {
		t.Fatalf("ClientRejected = %d, want 1", got)
	}
}

func TestSelfConnectViaHintDropped(t *testing.T) {
	hints := hint.NewStore(0)
	hints.Add(net.ParseIP("172.22.0.10"), "172.22.0.1")
	s, _, _ := newTestServer(t, Config{GatewayIP: "172.22.0.1"}, Options{Hints: hints})
	for i := 0; i < DefaultMaxInitialPackets; i++ {
		s.handlePacket(pingInitial(t), clientAddr(50008), nil)
	}
	waitFor(t, "self-connect count", func() bool { return s.Stats().SelfConnect == 1 })
	if got := s.Sessions(); got != 0 {
		t.Fatalf("self-connect session created")
	}
}

func TestPolicyBlockAndError(t *testing.T) {
	// api.example.test (the SNI in the synthetic hello) hits the
	// error branch: an unresolvable target must not create a session.
	decider := fakeDecider{fn: func(host string) policy.Decision {
		return policy.Decision{Action: "", Rule: "x", Err: fmt.Errorf("unresolvable")}
	}}
	s, _, _ := newTestServer(t, Config{}, Options{Decider: decider})
	s.handlePacket(fullHelloPacket(t), clientAddr(50009), nil)
	waitFor(t, "policy decision", func() bool {
		st := s.Stats()
		return st.PolicyBlock+st.PolicyError >= 1
	})
	// api.example.test hits the error branch (not the block branch).
	if got := s.Stats().PolicyError; got != 1 {
		t.Fatalf("PolicyError = %d, want 1", got)
	}
	if got := s.Sessions(); got != 0 {
		t.Fatalf("session created despite policy error")
	}
}

func TestPolicyBlockDrops(t *testing.T) {
	decider := fakeDecider{fn: func(host string) policy.Decision {
		return policy.Decision{Action: "REJECT", Rule: "block-rule"}
	}}
	s, _, _ := newTestServer(t, Config{}, Options{Decider: decider})
	s.handlePacket(fullHelloPacket(t), clientAddr(50010), nil)
	waitFor(t, "policy block", func() bool { return s.Stats().PolicyBlock == 1 })
	if got := s.Sessions(); got != 0 {
		t.Fatalf("session created despite REJECT")
	}
}

func TestVersionNegotiationInboundAndReply(t *testing.T) {
	s, lc, _ := newTestServer(t, Config{}, Options{})
	client := clientAddr(50011)
	// Inbound VN packet: counted, dropped, no reply.
	s.handlePacket(BuildVersionNegotiation([]byte{9, 9}, nil, SupportedVersions), client, nil)
	if got := s.Stats().VersionNegotiation; got != 1 {
		t.Fatalf("VersionNegotiation = %d, want 1", got)
	}
	if got := s.Sessions(); got != 0 {
		t.Fatalf("session created from VN packet")
	}
	if got := lc.sentCount(); got != 0 {
		t.Fatalf("server replied to a VN packet (%d sends)", got)
	}
	// Unsupported-version Initial: answered with VN, no session.
	// F7-16: the datagram must be at least 1200 bytes or no VN
	// reply is sent (RFC 9000 §14.1); pad the synthetic Initial.
	pkt := fullHelloPacket(t)
	pkt[1], pkt[2], pkt[3], pkt[4] = 0, 0, 0, 2 // version 0x00000002
	pkt = append(pkt, make([]byte, 1200-len(pkt))...)
	s.handlePacket(pkt, client, nil)
	waitFor(t, "VN reply", func() bool { return lc.sentCount() == 1 })
	if got := s.Stats().UnsupportedVersion; got != 1 {
		t.Fatalf("UnsupportedVersion = %d, want 1", got)
	}
	if got := s.Sessions(); got != 0 {
		t.Fatalf("session created from unsupported version")
	}
	lc.mu.Lock()
	reply := lc.sent[0]
	lc.mu.Unlock()
	if got := ClassifyPacket(reply); got != KindVersionNegotiation {
		t.Fatalf("reply classified %v, want KindVersionNegotiation", got)
	}
	_, dcid, scid, ok := ParseLongHeader(reply)
	if !ok {
		t.Fatal("reply is not a parseable long-header packet")
	}
	// F7-16: the reply DCID is the client's SCID (empty here) and
	// its SCID is the client's DCID {1..8} from the synthetic
	// Initial.
	if len(dcid) != 0 {
		t.Fatalf("reply DCID = %x, want empty (client SCID)", dcid)
	}
	wantSCID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if !bytes.Equal(scid, wantSCID) {
		t.Fatalf("reply SCID = %x, want %x", scid, wantSCID)
	}
	// A short (< 1200 byte) unsupported-version datagram gets no
	// VN reply at all.
	before := lc.sentCount()
	short := fullHelloPacket(t)[:100]
	short[1], short[2], short[3], short[4] = 0, 0, 0, 2
	s.handlePacket(short, client, nil)
	time.Sleep(100 * time.Millisecond)
	if got := lc.sentCount(); got != before {
		t.Fatalf("short datagram drew a VN reply (%d sends, want %d)", got, before)
	}
}

func TestDialErrorCounted(t *testing.T) {
	dialer := &fakeUDPDialer{err: fmt.Errorf("boom")}
	s, err := New(Config{Listen: ":443"}, Options{Egress: func(string) (egress.UDPDialer, bool) { return dialer, true }})
	if err != nil {
		t.Fatal(err)
	}
	s.conn = &fakeListenerConn{}
	s.handlePacket(fullHelloPacket(t), clientAddr(50012), nil)
	waitFor(t, "dial error", func() bool { return s.Stats().DialError == 1 })
	if got := s.Sessions(); got != 0 {
		t.Fatalf("session created despite dial error")
	}
}

func TestUnknownEgressAbandonsTakeover(t *testing.T) {
	// Policy selects a named exit the Egress hook cannot serve:
	// the server must abandon the takeover (no session, counted,
	// logged) instead of silently dropping the session, so the
	// client falls back to TCP on its own.
	decider := fakeDecider{fn: func(host string) policy.Decision {
		return policy.Decision{Action: "ghost-exit", Rule: "proxy-rule"}
	}}
	logged := make(chan string, 4)
	s, _, _ := newTestServer(t, Config{}, Options{
		Decider: decider,
		Egress:  func(action string) (egress.UDPDialer, bool) { return nil, false },
		Logf:    func(format string, args ...any) { logged <- fmt.Sprintf(format, args...) },
	})
	client := clientAddr(50013)
	s.handlePacket(fullHelloPacket(t), client, nil)
	waitFor(t, "abandoned takeover", func() bool { return s.Stats().DialError == 1 })
	if got := s.Sessions(); got != 0 {
		t.Fatalf("session created for unknown exit")
	}
	// A retransmitted Initial must not wedge anything either:
	// it fails the same way, and the client is free to fall
	// back to TCP instead of waiting on a half-open session.
	s.handlePacket(fullHelloPacket(t), client, nil)
	time.Sleep(100 * time.Millisecond)
	if got := s.Sessions(); got != 0 {
		t.Fatalf("session created on retransmit for unknown exit")
	}
	select {
	case msg := <-logged:
		if !strings.Contains(msg, "abandoning takeover") || !strings.Contains(msg, "falls back to TCP") {
			t.Fatalf("abandon log = %q, want takeover-abandon wording", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no abandon log line")
	}
}

// TestPendingBufferCaps proves the handshake buffer cannot grow
// without bound: with a (test-only) large MaxInitialPackets, 20
// ping Initials still leave at most 16 datagrams / 32KB buffered.
func TestPendingBufferCaps(t *testing.T) {
	s, _, _ := newTestServer(t, Config{MaxInitialPackets: 40}, Options{})
	client := clientAddr(50014)
	key := client.String()
	for i := 0; i < 20; i++ {
		s.handlePacket(pingInitial(t), client, nil)
	}
	s.pendMu.Lock()
	p, ok := s.pending[key]
	var n, nbytes int
	if ok {
		n, nbytes = len(p.packets), p.bytes
	}
	s.pendMu.Unlock()
	if !ok {
		t.Fatal("no pending handshake after ping Initials")
	}
	if n > maxPendingDatagrams {
		t.Fatalf("buffered %d datagrams, want <= %d", n, maxPendingDatagrams)
	}
	if nbytes > maxPendingBytes {
		t.Fatalf("buffered %d bytes, want <= %d", nbytes, maxPendingBytes)
	}
}

func TestConfigDefaultsAndValidation(t *testing.T) {
	cfg := Config{Listen: ":443"}.WithDefaults()
	if cfg.MaxSessions != DefaultMaxSessions || cfg.IdleTimeout != DefaultIdleTimeout ||
		cfg.MaxInitialPackets != DefaultMaxInitialPackets || len(cfg.ClientCIDRs) != 1 {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	if err := cfg.ValidateServer(); err != nil {
		t.Fatalf("defaulted config invalid: %v", err)
	}
	bad := []Config{
		{Listen: ""},
		{Listen: ":443", ClientCIDRs: []string{"not-a-cidr"}},
		{Listen: ":443", ClientCIDRs: []string{"172.22.0.0/16"}, GatewayIP: "nope"},
		{Listen: ":443", ClientCIDRs: []string{"172.22.0.0/16"}, MaxSessions: 0, IdleTimeout: time.Second, MaxInitialPackets: 1, PendingTimeout: time.Second},
	}
	for i, c := range bad {
		if err := c.ValidateServer(); err == nil {
			t.Fatalf("invalid config %d accepted: %+v", i, c)
		}
	}
	if _, err := New(Config{}, Options{}); err == nil {
		t.Fatal("empty config accepted")
	}
}

// TestBareProxyDecisionDialsDirect (P1): a bare proxy decision
// (Action "proxy", Egress "DIRECT" — the GoogleFix shape at
// FINAL=DIRECT) routes through the DIRECT egress in QUIC
// establish, exactly like the TCP gateway does, and creates a
// session. A named-exit proxy would route through that exit
// instead (see TestUnknownEgressAbandonsTakeover).
func TestBareProxyDecisionDialsDirect(t *testing.T) {
	decider := fakeDecider{fn: func(host string) policy.Decision {
		return policy.Decision{Action: "proxy", Egress: "DIRECT", Rule: "google-fix"}
	}}
	var gotAction string
	var mu sync.Mutex
	dialer := &fakeUDPDialer{}
	s, _, _ := newTestServer(t, Config{}, Options{
		Decider: decider,
		Egress: func(action string) (egress.UDPDialer, bool) {
			mu.Lock()
			gotAction = action
			mu.Unlock()
			if action == egress.Direct {
				return dialer, true
			}
			return nil, false
		},
	})
	client := clientAddr(50015)
	s.handlePacket(fullHelloPacket(t), client, nil)
	waitFor(t, "bare-proxy session", func() bool { return s.Sessions() == 1 })
	mu.Lock()
	action := gotAction
	mu.Unlock()
	if action != egress.Direct {
		t.Fatalf("QUIC egress for bare proxy = %q, want %q", action, egress.Direct)
	}
	if len(dialer.targets) == 0 || dialer.targets[0] != "api.example.test:443" {
		t.Fatalf("QUIC dial targets = %v, want [api.example.test:443]", dialer.targets)
	}
}

// One source spraying unsupported-version Initials gets at most
// the burst of Version Negotiation replies (L40); a different
// source is unaffected.
func TestVersionNegotiationRateLimitedPerSource(t *testing.T) {
	s, lc, _ := newTestServer(t, Config{}, Options{})
	client := clientAddr(50011)
	mkPkt := func() []byte {
		pkt := fullHelloPacket(t)
		pkt[1], pkt[2], pkt[3], pkt[4] = 0, 0, 0, 2 // version 0x00000002
		return append(pkt, make([]byte, 1200-len(pkt))...)
	}
	for i := 0; i < 10; i++ {
		s.handlePacket(mkPkt(), client, nil)
	}
	if got := lc.sentCount(); got != vnBurst {
		t.Fatalf("VN replies to one spraying source = %d, want the burst of %d", got, vnBurst)
	}
	// A different source still gets its reply.
	s.handlePacket(mkPkt(), clientAddr(50012), nil)
	if got := lc.sentCount(); got != vnBurst+1 {
		t.Fatalf("VN replies after a second source = %d, want %d", got, vnBurst+1)
	}
}

// A plain UDP read may return a prefix without an error. A wrapped
// relay can instead signal overflow with an explicit short-buffer error.
type datagramRelay struct {
	*fakeRelay
	packets [][]byte
}

func (r *datagramRelay) Read(p []byte) (int, error) {
	if len(r.packets) == 0 {
		return 0, net.ErrClosed
	}
	pkt := r.packets[0]
	r.packets = r.packets[1:]
	if pkt == nil {
		return copy(p, "partial"), fmt.Errorf("relay: %w", io.ErrShortBuffer)
	}
	return copy(p, pkt), nil
}

func TestRelayLoopLargeDatagrams(t *testing.T) {
	s, listener, _ := newTestServer(t, Config{}, Options{})
	client := clientAddr(50015)
	key := client.String()
	large := bytes.Repeat([]byte{0xa7}, 8192)
	max := bytes.Repeat([]byte{0x8d}, egress.MaxUDPPayload)
	relay := &datagramRelay{newFakeRelay(), [][]byte{large, make([]byte, egress.MaxUDPPayload+20), nil, max}}
	sess := newSession(client, relay, "example.test", nil)
	s.sessions.Store(key, sess)
	s.stats.sessionsActive.Add(1)
	s.relayLoop(sess, key)
	st := s.Stats()
	if st.Truncated != 2 || st.RelayedToClient != 2 || len(listener.sent) != 2 {
		t.Fatalf("unexpected relay stats: %+v, sent %d", st, len(listener.sent))
	}
	if !bytes.Equal(listener.sent[0], large) || !bytes.Equal(listener.sent[1], max) {
		t.Fatal("large downstream datagram corrupted")
	}
}
