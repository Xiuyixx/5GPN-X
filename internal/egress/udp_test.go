package egress

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDirectUDPDialerDialsAndWrites(t *testing.T) {
	// NOTE: this sandbox delivers UDP only to listening sockets,
	// never to connected ones (a loopback echo reply times out
	// here, as does the pre-existing TestConfiguredDNS); so the
	// test asserts server-side receipt instead of an echo reply.
	// The echo/read direction is exercised on the real gateway.
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	received := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 1500)
		n, _, err := ln.ReadFromUDP(buf)
		if err != nil {
			return
		}
		received <- append([]byte(nil), buf[:n]...)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := NewDirectUDPDialer().DialUDP(ctx, ln.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if string(got) != "ping" {
			t.Fatalf("server received %q, want ping", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server never received the datagram")
	}
}

func TestDirectUDPDialerSelfGuard(t *testing.T) {
	ResetGatewayRegistry()
	defer ResetGatewayRegistry()
	SetGatewayIP(net.ParseIP("127.0.0.1"))
	// Under PublicOnly the gateway address is refused before dialing.
	ctx, cancel := context.WithTimeout(PublicOnly(context.Background()), 5*time.Second)
	defer cancel()
	if _, err := NewDirectUDPDialer().DialUDP(ctx, "127.0.0.1:443"); err == nil {
		t.Fatal("dial to a gateway IP succeeded under PublicOnly")
	} else if !strings.Contains(err.Error(), "self-connection") {
		t.Fatalf("unexpected error: %v", err)
	}
	// Without PublicOnly the guard does not apply.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := NewDirectUDPDialer().DialUDP(ctx2, ln.LocalAddr().String()); err != nil {
		t.Fatalf("loopback dial without PublicOnly failed: %v", err)
	}
}

func TestDirectUDPDialerDomainPassthrough(t *testing.T) {
	// D23: a domain target is passed through to DialContext
	// (resolved inside Go) instead of a pre-resolve LookupIP
	// loop. "localhost" resolves to loopback here; without
	// PublicOnly the guard does not apply, so the dial succeeds
	// against a listening UDP socket.
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	target := "localhost:" + strings.TrimPrefix(ln.LocalAddr().String(), "127.0.0.1:")
	conn, err := NewDirectUDPDialer().DialUDP(ctx, target)
	if err != nil {
		t.Fatalf("domain passthrough dial %q: %v", target, err)
	}
	defer conn.Close()
}

func TestDirectUDPDialerSelfGuardViaResolve(t *testing.T) {
	// D23: the post-resolve guard (ControlContext) still refuses
	// a domain that resolves to the gateway, with no extra
	// pre-resolve lookup. "localhost" resolves to 127.0.0.1 /
	// ::1; both are refused under PublicOnly (gateway IP /
	// non-public).
	ResetGatewayRegistry()
	defer ResetGatewayRegistry()
	SetGatewayIP(net.ParseIP("127.0.0.1"))
	ctx, cancel := context.WithTimeout(PublicOnly(context.Background()), 5*time.Second)
	defer cancel()
	if _, err := NewDirectUDPDialer().DialUDP(ctx, "localhost:443"); err == nil {
		t.Fatal("dial to a domain resolving to the gateway succeeded under PublicOnly")
	} else if !strings.Contains(err.Error(), "self-connection") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestDialUDPViaValidation(t *testing.T) {
	ctx := context.Background()
	if _, err := DialUDPVia(ctx, nil, "example.test:443"); err == nil {
		t.Fatal("nil dialer accepted")
	}
	if _, err := DialUDPVia(ctx, NewDirectUDPDialer(), "no-port"); err == nil {
		t.Fatal("target without port accepted")
	}
}

// fakeSOCKS5UDP implements just enough of a SOCKS5 bridge for the
// UDP ASSOCIATE test: greeting, ASSOCIATE (optionally reporting an
// unspecified relay address), and a UDP relay that echoes the
// payload back with the same SOCKS5 UDP header.
type fakeSOCKS5UDP struct {
	tcpLn    net.Listener
	udpConn  *net.UDPConn
	assocOK  bool
	relayIP  string // BND.IP to report; "" means 0.0.0.0
	received chan []byte
}

func startFakeSOCKS5UDP(t *testing.T, assocOK bool, relayIP string) *fakeSOCKS5UDP {
	t.Helper()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSOCKS5UDP{udpConn: udp, assocOK: assocOK, relayIP: relayIP, received: make(chan []byte, 16)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.tcpLn = ln
	go f.serveTCP()
	go f.serveUDP()
	t.Cleanup(func() {
		_ = ln.Close()
		_ = udp.Close()
	})
	return f
}

func (f *fakeSOCKS5UDP) serveTCP() {
	for {
		c, err := f.tcpLn.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			r := bufio.NewReader(c)
			hello := make([]byte, 3)
			if _, err := io.ReadFull(r, hello); err != nil {
				return
			}
			_, _ = c.Write([]byte{5, 0})
			req := make([]byte, 10)
			if _, err := io.ReadFull(r, req); err != nil {
				return
			}
			if !f.assocOK || req[1] != 3 {
				_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
				return
			}
			relay := f.udpConn.LocalAddr().(*net.UDPAddr)
			if f.relayIP == "localhost" {
				// ATYP=3 domain relay (F7-26 test case).
				resp := []byte{5, 0, 0, 3, byte(len(f.relayIP))}
				resp = append(resp, f.relayIP...)
				resp = append(resp, byte(relay.Port>>8), byte(relay.Port))
				_, _ = c.Write(resp)
			} else {
				ip := relay.IP.To4()
				if f.relayIP == "" {
					ip = net.IPv4(0, 0, 0, 0)
				}
				resp := []byte{5, 0, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(relay.Port >> 8), byte(relay.Port)}
				_, _ = c.Write(resp)
			}
			// Hold the association open until the client closes.
			_, _ = io.Copy(io.Discard, r)
		}(c)
	}
}

func (f *fakeSOCKS5UDP) serveUDP() {
	buf := make([]byte, 65535)
	for {
		n, peer, err := f.udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		payload, err := stripSocks5UDPHeader(buf[:n])
		if err != nil {
			continue
		}
		// Record the decapsulated payload (the sandbox cannot
		// deliver a UDP reply to the dialled conn, so the test
		// asserts receipt here; Read decapsulation is covered by
		// TestSocks5UDPConnReadStripsHeader below).
		select {
		case f.received <- append([]byte(nil), payload...):
		default:
		}
		_ = peer
	}
}

func TestSOCKS5UDPDialerAssociateAndRelay(t *testing.T) {
	// "localhost" = bridge reports the relay as a domain (F7-26):
	// it must be resolved as that domain, not replaced with the
	// upstream host.
	for _, relayIP := range []string{"127.0.0.1", "", "localhost"} { // "" = bridge reports 0.0.0.0
		f := startFakeSOCKS5UDP(t, true, relayIP)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := NewSOCKS5UDPDialer(f.tcpLn.Addr().String()).DialUDP(ctx, "example.test:443")
		cancel()
		if err != nil {
			t.Fatalf("relayIP=%q: DialUDP: %v", relayIP, err)
		}
		if _, err := conn.Write([]byte("quic-payload")); err != nil {
			t.Fatalf("relayIP=%q: Write: %v", relayIP, err)
		}
		select {
		case got := <-f.received:
			if string(got) != "quic-payload" {
				t.Fatalf("relayIP=%q: relay received %q, want quic-payload", relayIP, got)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("relayIP=%q: relay never received the datagram", relayIP)
		}
		_ = conn.Close()
	}
}

// TestSocks5UDPConnReadStripsHeader covers the Read direction,
// which cannot be tested end-to-end in this sandbox (UDP replies
// to a connected socket never arrive here). The wrapper's UDP
// socket is a listening one, so a datagram sent to it is delivered.
func TestSocks5UDPConnReadStripsHeader(t *testing.T) {
	recv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer recv.Close()
	conn := &socks5UDPConn{udp: recv}
	sender, err := net.DialUDP("udp", nil, recv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	hdr, err := socks5UDPHeader("203.0.113.7", 443)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sender.Write(append(hdr, []byte("reply-payload")...)); err != nil {
		t.Fatal(err)
	}
	_ = recv.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "reply-payload" {
		t.Fatalf("Read: %q %v", buf[:n], err)
	}
}

func TestSOCKS5UDPDialerAssociateRejected(t *testing.T) {
	f := startFakeSOCKS5UDP(t, false, "127.0.0.1")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := NewSOCKS5UDPDialer(f.tcpLn.Addr().String()).DialUDP(ctx, "example.test:443"); err == nil {
		t.Fatal("rejected ASSOCIATE accepted")
	}
}

func TestSOCKS5UDPDialerSelfGuard(t *testing.T) {
	ResetGatewayRegistry()
	defer ResetGatewayRegistry()
	SetGatewayHost("gw.example.test")
	SetGatewayIP(net.ParseIP("203.0.113.10"))
	ctx, cancel := context.WithTimeout(PublicOnly(context.Background()), 5*time.Second)
	defer cancel()
	// Upstream is unroutable on purpose: a refusal must come from
	// the guard before any upstream connection is attempted.
	d := NewSOCKS5UDPDialer("127.0.0.1:1")
	for _, target := range []string{"gw.example.test:443", "203.0.113.10:443", "127.0.0.1:443"} {
		if _, err := d.DialUDP(ctx, target); err == nil || !strings.Contains(err.Error(), "self-connection") {
			t.Fatalf("SOCKS5 UDP dial %s err=%v, want self-connection refusal", target, err)
		}
	}
}

func TestSocks5UDPHeaderRoundTrip(t *testing.T) {
	for _, host := range []string{"example.test", "203.0.113.7", "2001:db8::1"} {
		hdr, err := socks5UDPHeader(host, 443)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := stripSocks5UDPHeader(append(hdr, []byte("data")...))
		if err != nil || string(payload) != "data" {
			t.Fatalf("host %s: payload %q err %v", host, payload, err)
		}
	}
	if _, err := stripSocks5UDPHeader([]byte{0, 0, 1, 1, 1, 2, 3, 4, 0, 0}); err == nil {
		t.Fatal("fragmented datagram accepted")
	}
	if _, err := stripSocks5UDPHeader([]byte{0, 0}); err == nil {
		t.Fatal("truncated datagram accepted")
	}
}

func socks5TestPair(t testing.TB) (*socks5UDPConn, *socks5UDPConn) {
	t.Helper()
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { recv.Close() })
	send, err := net.DialUDP("udp4", nil, recv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { send.Close() })
	hdr, err := socks5UDPHeader("example.test", 443)
	if err != nil {
		t.Fatal(err)
	}
	return &socks5UDPConn{udp: send, header: hdr}, &socks5UDPConn{udp: recv}
}

func TestSOCKS5UDPLargeDatagrams(t *testing.T) {
	send, recv := socks5TestPair(t)
	if err := recv.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// A maximum domain header is 262 bytes, not 256.
	hdr, err := socks5UDPHeader(strings.Repeat("x", 255), 443)
	if err != nil {
		t.Fatal(err)
	}
	send.header = hdr
	for _, tc := range []struct{ size, capacity int }{{1200, 1200}, {1201, 1200}, {8192, 1200}, {8192, 8191}, {8192, 8192}, {64000, MaxUDPPayload + 1}} {
		p := bytes.Repeat([]byte{byte(tc.size + 1)}, tc.size)
		if n, err := send.Write(p); err != nil || n != len(p) {
			t.Fatalf("write %d: %d %v", tc.size, n, err)
		}
		buf := make([]byte, tc.capacity)
		n, err := recv.Read(buf)
		if tc.size > tc.capacity {
			if n != 0 || err != io.ErrShortBuffer {
				t.Fatalf("overflow %d into %d: n=%d err=%v", tc.size, tc.capacity, n, err)
			}
		} else if err != nil || !bytes.Equal(buf[:n], p) {
			t.Fatalf("read %d into %d: n=%d err=%v", tc.size, tc.capacity, n, err)
		}
	}
}

func TestSOCKS5UDPConcurrentIO(t *testing.T) {
	send, recv := socks5TestPair(t)
	if err := recv.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	const count = 12
	var wg sync.WaitGroup
	got := make(chan byte, count)
	for i := range count {
		wg.Add(2)
		go func() {
			defer wg.Done()
			p := bytes.Repeat([]byte{byte(i)}, 1200)
			if _, err := send.Write(p); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, 1200)
			n, err := recv.Read(buf)
			if err != nil || n != len(buf) || !bytes.Equal(buf, bytes.Repeat(buf[:1], n)) {
				t.Errorf("corrupt concurrent read: n=%d err=%v", n, err)
				return
			}
			got <- buf[0]
		}()
	}
	wg.Wait()
	close(got)
	seen := map[byte]bool{}
	for id := range got {
		seen[id] = true
	}
	if len(seen) != count {
		t.Fatalf("got %d distinct packets, want %d", len(seen), count)
	}
}

// Keep the old dynamically sized receive buffer in a separate call, as
// in the original Read method, so it isn't folded into a stack array.
func baselineSOCKS5Read(udp *net.UDPConn, dst []byte) (int, error) {
	tmp := make([]byte, len(dst)+256)
	n, err := udp.Read(tmp)
	if err != nil {
		return 0, err
	}
	payload, err := stripSocks5UDPHeader(tmp[:n])
	if err != nil {
		return 0, err
	}
	return copy(dst, payload), nil
}

func BenchmarkSOCKS5UDPDatagram(b *testing.B) {
	for _, mode := range []string{"baseline", "reuse"} {
		b.Run(mode, func(b *testing.B) {
			send, recv := socks5TestPair(b)
			if err := recv.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
				b.Fatal(err)
			}
			p := make([]byte, 1200)
			dst := make([]byte, MaxUDPPayload+1)
			b.SetBytes(int64(len(p)))
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if mode == "baseline" {
					// Pre-change packet construction and 2048-byte pump read.
					hdr, err := socks5UDPHeader("example.test", 443)
					if err != nil {
						b.Fatal(err)
					}
					pkt := make([]byte, 0, len(hdr)+len(p))
					pkt = append(pkt, hdr...)
					pkt = append(pkt, p...)
					if _, err := send.udp.Write(pkt); err != nil {
						b.Fatal(err)
					}
					if n, err := baselineSOCKS5Read(recv.udp, dst[:2048]); err != nil || n != len(p) {
						b.Fatalf("read %d: %v", n, err)
					}
				} else {
					if _, err := send.Write(p); err != nil {
						b.Fatal(err)
					}
					if n, err := recv.Read(dst); err != nil || n != len(p) {
						b.Fatalf("read %d: %v", n, err)
					}
				}
			}
		})
	}
}
