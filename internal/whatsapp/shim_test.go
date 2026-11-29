package whatsapp

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestShimConfigFromEnv(t *testing.T) {
	t.Setenv("WA_SHIM_LISTEN", "127.0.0.1")
	t.Setenv("WA_SHIM_PORT", "8443")
	t.Setenv("WA_SHIM_BACKEND", "127.0.0.1:9443")
	t.Setenv("WA_SHIM_WA_HOST", "wa.example.test")
	t.Setenv("WA_SHIM_WA_PORT", "444")
	t.Setenv("WA_SHIM_RESOLVER", "9.9.9.9, 149.112.112.112")
	t.Setenv("WA_SHIM_ALLOW_CIDR", "10.0.0.0/8")
	t.Setenv("WA_SHIM_SELF_IPS", "203.0.113.1")
	t.Setenv("WA_SHIM_PEEK_TIMEOUT", "5")
	t.Setenv("WA_SHIM_CONNECT_TIMEOUT", "10")
	t.Setenv("WA_SHIM_DNS_TTL", "120")
	t.Setenv("WA_SHIM_MAXCONN", "100")

	cfg := ShimConfigFromEnv()
	if cfg.Listen != "127.0.0.1" || cfg.Port != 8443 || cfg.Backend != "127.0.0.1:9443" {
		t.Fatalf("listen/backend mismatch: %+v", cfg)
	}
	if cfg.WAHost != "wa.example.test" || cfg.WAPort != 444 {
		t.Fatalf("WA host/port mismatch: %+v", cfg)
	}
	if len(cfg.Resolvers) != 2 || cfg.Resolvers[0] != "9.9.9.9" || cfg.Resolvers[1] != "149.112.112.112" {
		t.Fatalf("resolvers=%v", cfg.Resolvers)
	}
	if len(cfg.AllowCIDRs) != 1 || cfg.AllowCIDRs[0].String() != "10.0.0.0/8" {
		t.Fatalf("allow=%v", cfg.AllowCIDRs)
	}
	if _, ok := cfg.SelfIPs["203.0.113.1"]; !ok {
		t.Fatalf("self IPs missing env entry: %v", cfg.SelfIPs)
	}
	if _, ok := cfg.SelfIPs["127.0.0.1"]; !ok {
		t.Fatalf("self IPs missing built-in 127.0.0.1: %v", cfg.SelfIPs)
	}
	if cfg.PeekTimeout != 5*time.Second || cfg.ConnectTimeout != 10*time.Second || cfg.DNSTTL != 120*time.Second {
		t.Fatalf("timeouts=%v/%v/%v", cfg.PeekTimeout, cfg.ConnectTimeout, cfg.DNSTTL)
	}
	if cfg.MaxConn != 100 {
		t.Fatalf("maxconn=%d", cfg.MaxConn)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestDefaultShimConfig(t *testing.T) {
	cfg := DefaultShimConfig()
	if cfg.Listen != "0.0.0.0" || cfg.Port != 443 || cfg.Backend != "127.0.0.1:8443" {
		t.Fatalf("defaults mismatch: %+v", cfg)
	}
	if cfg.WAHost != "g.whatsapp.net" || cfg.WAPort != 443 {
		t.Fatalf("WA defaults mismatch: %+v", cfg)
	}
	if len(cfg.Resolvers) != 2 || cfg.Resolvers[0] != "1.1.1.1" || cfg.Resolvers[1] != "8.8.8.8" {
		t.Fatalf("resolver defaults=%v", cfg.Resolvers)
	}
	if len(cfg.AllowCIDRs) != 2 {
		t.Fatalf("allow defaults=%v", cfg.AllowCIDRs)
	}
	if cfg.PeekTimeout != 3*time.Second || cfg.ConnectTimeout != 8*time.Second ||
		cfg.DNSTTL != 60*time.Second || cfg.MaxConn != 8192 {
		t.Fatalf("timeout/maxconn defaults mismatch: %+v", cfg)
	}
	if !cfg.SourceAllowed(net.ParseIP("172.22.5.6")) || !cfg.SourceAllowed(net.ParseIP("127.0.0.1")) {
		t.Fatal("default allow CIDRs reject expected clients")
	}
	if cfg.SourceAllowed(net.ParseIP("8.8.8.8")) {
		t.Fatal("default allow CIDRs accept a public IP")
	}
}

// echoServer is a local TCP echo backend; conns counts accepted connections.
type echoServer struct {
	ln    net.Listener
	conns atomic.Int32
}

func startEcho(t *testing.T) *echoServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &echoServer{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.conns.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

func startShim(t *testing.T, cfg ShimConfig, resolver *Resolver) string {
	t.Helper()
	shim, err := NewShim(cfg, resolver)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { _ = shim.Close() })
	go func() { _ = shim.Serve(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if addr := shim.Addr(); addr != "" {
			return addr
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("shim did not start listening")
	return ""
}

func roundTrip(t *testing.T, addr string, payload []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	// Half-close the write side so the echo server flushes its reply.
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestShimRelaysPlainTrafficToBackend(t *testing.T) {
	backend := startEcho(t)
	cfg := DefaultShimConfig()
	cfg.Listen = "127.0.0.1"
	cfg.Port = 0
	cfg.Backend = backend.ln.Addr().String()
	addr := startShim(t, cfg, nil)

	payload := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\nhello")
	if got := roundTrip(t, addr, payload); string(got) != string(payload) {
		t.Fatalf("backend echo=%q, want %q", got, payload)
	}
	if backend.conns.Load() != 1 {
		t.Fatalf("backend connections=%d, want 1", backend.conns.Load())
	}
}

func TestShimRoutesWhatsAppToEdge(t *testing.T) {
	backend := startEcho(t)
	edge := startEcho(t)
	edgePort := edge.ln.Addr().(*net.TCPAddr).Port

	cfg := DefaultShimConfig()
	cfg.Listen = "127.0.0.1"
	cfg.Port = 0
	cfg.Backend = backend.ln.Addr().String()
	cfg.WAHost = "127.0.0.1" // IP literal, resolved without DNS
	cfg.WAPort = edgePort
	// 127.0.0.1 is a built-in self IP; the test resolver excludes it so
	// the literal edge address is usable here.
	resolver := NewResolver(cfg)
	resolver.selfIPs = map[string]struct{}{}
	addr := startShim(t, cfg, resolver)

	payload := []byte{0x45, 0x44, 0x00, 0x01, 'h', 'e', 'l', 'l', 'o'}
	if got := roundTrip(t, addr, payload); string(got) != string(payload) {
		t.Fatalf("edge echo=%q, want %q", got, payload)
	}
	time.Sleep(100 * time.Millisecond)
	if backend.conns.Load() != 0 {
		t.Fatalf("WhatsApp traffic reached the backend (%d conns)", backend.conns.Load())
	}
	if edge.conns.Load() != 1 {
		t.Fatalf("edge connections=%d, want 1", edge.conns.Load())
	}
}

func TestShimFailsOpenWhenEdgeDown(t *testing.T) {
	backend := startEcho(t)
	// Reserve then close a port so the edge dial fails.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	cfg := DefaultShimConfig()
	cfg.Listen = "127.0.0.1"
	cfg.Port = 0
	cfg.Backend = backend.ln.Addr().String()
	cfg.WAHost = "127.0.0.1"
	cfg.WAPort = deadPort
	resolver := NewResolver(cfg)
	resolver.selfIPs = map[string]struct{}{}
	addr := startShim(t, cfg, resolver)

	payload := []byte{'W', 'A', 0x06, 0x03, 'f', 'a', 'i', 'l', 'o', 'p', 'e', 'n'}
	if got := roundTrip(t, addr, payload); string(got) != string(payload) {
		t.Fatalf("fail-open echo=%q, want %q", got, payload)
	}
	if backend.conns.Load() != 1 {
		t.Fatalf("backend connections=%d, want 1 after fail-open", backend.conns.Load())
	}
}

func TestShimWhatsAppFromDisallowedSourceGoesToBackend(t *testing.T) {
	backend := startEcho(t)
	cfg := DefaultShimConfig()
	cfg.Listen = "127.0.0.1"
	cfg.Port = 0
	cfg.Backend = backend.ln.Addr().String()
	// Only the transparent-proxy client range is allowed; the local test
	// client (127.0.0.1) is not.
	_, n, _ := net.ParseCIDR("172.22.0.0/16")
	cfg.AllowCIDRs = []*net.IPNet{n}
	addr := startShim(t, cfg, nil)

	payload := []byte{0x45, 0x44, 0x00, 0x01, 'x'}
	if got := roundTrip(t, addr, payload); string(got) != string(payload) {
		t.Fatalf("backend echo=%q, want %q", got, payload)
	}
	if backend.conns.Load() != 1 {
		t.Fatalf("backend connections=%d, want 1", backend.conns.Load())
	}
}
