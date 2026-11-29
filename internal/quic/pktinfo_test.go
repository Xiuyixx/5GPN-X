//go:build linux

package quic

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// TestPktinfoOOBRoundTrip checks the ancillary-data helpers: a
// built IP_PKTINFO / IPV6_PKTINFO message parses back to the same
// destination address.
func TestPktinfoOOBRoundTrip(t *testing.T) {
	src4 := net.ParseIP("203.0.113.27")
	if dst := parsePktinfo(buildPktinfoOOB(false, src4)); !dst.Equal(src4) {
		t.Fatalf("IPv4 oob round-trip = %v, want 203.0.113.27", dst)
	}
	src6 := net.ParseIP("2001:db8::1")
	if dst := parsePktinfo(buildPktinfoOOB(true, src6)); !dst.Equal(src6) {
		t.Fatalf("IPv6 oob round-trip = %v, want 2001:db8::1", dst)
	}
	// An IPv6 address does not fit an IPv4 socket.
	if oob := buildPktinfoOOB(false, src6); oob != nil {
		t.Fatalf("IPv4 oob for an IPv6 address = %x, want nil", oob)
	}
	// Empty ancillary data reports no destination.
	if dst := parsePktinfo(nil); dst != nil {
		t.Fatalf("parse of empty oob = %v, want nil", dst)
	}
}

// TestPktinfoRealSocketRoundTrip is the socket-level check for N1:
// a wildcard listener reports the destination a datagram was sent
// to, and a reply sent with that address as its source arrives
// from it.
//
// Sandbox limit: this sandbox permits UDP only between 127.0.0.1
// endpoints (sending to any other local address, e.g. a second
// loopback alias or the host interface address, fails with EPERM),
// so the discriminating case — dialled destination != kernel-chosen
// source — cannot be exercised here. That case is covered by the
// server-level tests below (which assert the recorded source) and
// must be re-verified on the test server with aioquic against the
// synthetic gateway IP (acceptance §9 item B).
func TestPktinfoRealSocketRoundTrip(t *testing.T) {
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("0.0.0.0"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	pc, err := newPktinfoConn(ln)
	if err != nil {
		t.Fatalf("newPktinfoConn: %v", err)
	}
	port := ln.LocalAddr().(*net.UDPAddr).Port

	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}
	if _, err := client.WriteToUDP([]byte("ping"), target); err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skip("sandbox blocks UDP sendto (EPERM); run on the test server")
		}
		t.Fatal(err)
	}

	buf := make([]byte, 1024)
	n, src, dst, err := pc.ReadFromUDPWithDst(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != "ping" {
		t.Fatalf("read %q, want ping", buf[:n])
	}
	if !dst.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("reported destination = %v, want 127.0.0.1", dst)
	}
	if _, err := pc.WriteToUDPFrom([]byte("reply"), src, dst); err != nil {
		t.Fatalf("reply: %v", err)
	}
	n, from, err := client.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("client read of reply: %v", err)
	}
	if string(buf[:n]) != "reply" {
		t.Fatalf("client read %q, want reply", buf[:n])
	}
	if !from.IP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("reply source = %v, want 127.0.0.1 (the dialled destination)", from.IP)
	}
}

// TestServerRepliesUseDialledDestination checks the server threads
// the dialled destination through the handshake into the session:
// a relayed datagram must be sent from that address, not from a
// kernel-chosen one. 203.0.113.7 (TEST-NET-3) stands in for the
// synthetic gateway IP.
func TestServerRepliesUseDialledDestination(t *testing.T) {
	s, lc, dialer := newTestServer(t, Config{}, Options{})
	client := clientAddr(50020)
	dst := net.ParseIP("203.0.113.7")
	s.handlePacket(fullHelloPacket(t), client, dst)
	waitFor(t, "session", func() bool { return s.Sessions() == 1 })
	relay := dialer.lastRelay()
	if relay == nil {
		t.Fatal("no relay dialled")
	}
	relay.inbound <- []byte{0x40, 7, 7, 7}
	waitFor(t, "relay to client", func() bool { return lc.sentCount() == 1 })
	if got := lc.sentSrc(0); !got.Equal(dst) {
		t.Fatalf("relay reply source = %v, want %v (the dialled destination)", got, dst)
	}
}

// TestVersionNegotiationReplyUsesDialledDestination checks the same
// threading for the pre-session path: a Version Negotiation reply to
// an unsupported-version Initial must also come from the dialled
// destination.
func TestVersionNegotiationReplyUsesDialledDestination(t *testing.T) {
	s, lc, _ := newTestServer(t, Config{}, Options{})
	client := clientAddr(50021)
	dst := net.ParseIP("203.0.113.7")
	pkt := fullHelloPacket(t)
	pkt[1], pkt[2], pkt[3], pkt[4] = 0, 0, 0, 2 // version 0x00000002
	s.handlePacket(pkt, client, dst)
	waitFor(t, "VN reply", func() bool { return lc.sentCount() == 1 })
	if got := lc.sentSrc(0); !got.Equal(dst) {
		t.Fatalf("VN reply source = %v, want %v (the dialled destination)", got, dst)
	}
}

// TestServeVersionNegotiationReplySource is the end-to-end N1 check
// through Serve on a real wildcard socket: the Version Negotiation
// reply to an unsupported-version Initial must come from the
// address the client dialled. The client CIDR is narrowed to
// loopback for the test (production uses 172.22.0.0/16); see the
// sandbox note on TestPktinfoRealSocketRoundTrip for why the
// dialled address here is 127.0.0.1.
func TestServeVersionNegotiationReplySource(t *testing.T) {
	const port = 45443
	probe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("0.0.0.0"), Port: port})
	if err != nil {
		t.Skipf("port %d busy, skipping Serve-level check: %v", port, err)
	}
	probe.Close()

	s, err := New(Config{
		Listen:      "0.0.0.0:45443",
		ClientCIDRs: []string{"127.0.0.0/8"},
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- s.Serve(ctx) }()
	defer func() {
		cancel()
		select {
		case <-serveErr:
		case <-time.After(3 * time.Second):
		}
	}()
	// Give Serve a moment to bind (a failed bind surfaces here as
	// a serve error rather than a silent test timeout).
	select {
	case err := <-serveErr:
		t.Fatalf("Serve returned early: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	pkt := fullHelloPacket(t)
	pkt[1], pkt[2], pkt[3], pkt[4] = 0, 0, 0, 2 // version 0x00000002
	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}
	if _, err := client.WriteToUDP(pkt, target); err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skip("sandbox blocks UDP sendto (EPERM); run on the test server")
		}
		t.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, from, err := client.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no reply from server: %v", err)
	}
	if got := ClassifyPacket(buf[:n]); got != KindVersionNegotiation {
		t.Fatalf("reply classified %v, want KindVersionNegotiation", got)
	}
	if !from.IP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("VN reply source = %v, want 127.0.0.1 (the dialled destination)", from.IP)
	}
}
