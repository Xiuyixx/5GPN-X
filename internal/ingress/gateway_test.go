package ingress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/hint"
	"github.com/Xiuyixx/5GPN-X/internal/policy"
)

// echoBackend is a TCP echo listener.
func echoBackend(t testing.TB) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln
}

// fakeDialer records dial targets and dials the echo backend.
type fakeDialer struct {
	mu      sync.Mutex
	targets []string
	backend string
}

func (d *fakeDialer) DialContext(_ context.Context, target string) (net.Conn, error) {
	d.mu.Lock()
	d.targets = append(d.targets, target)
	d.mu.Unlock()
	return net.Dial("tcp", d.backend)
}

func (d *fakeDialer) dialed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.targets...)
}

type fakePolicy struct {
	decision policy.Decision
}

func (p fakePolicy) MatchContext(_ context.Context, _ policy.Target) policy.Decision {
	return p.decision
}

func directPolicy() fakePolicy {
	return fakePolicy{decision: policy.Decision{Action: "DIRECT", Rule: "FINAL"}}
}

func startGateway(t testing.TB, cfg GatewayConfig) *Gateway {
	t.Helper()
	return startObservedGateway(t, cfg, nil)
}

func startObservedGateway(t testing.TB, cfg GatewayConfig, observer func(bool, int64)) *Gateway {
	t.Helper()
	if len(cfg.ClientCIDRs) == 0 {
		// Tests dial from loopback; the production zero value
		// (DefaultClientCIDR, 172.22.0.0/16 — D19) would deny
		// them, so opt these gateways into loopback explicitly.
		_, loopback, _ := net.ParseCIDR("127.0.0.0/8")
		cfg.ClientCIDRs = []*net.IPNet{loopback}
	}
	g, err := NewGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	g.SetDialObserver(observer)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { g.Close() })
	go g.Serve(ctx)
	for i := 0; i < 200; i++ {
		if (cfg.HTTPListen != "" && g.HTTPAddr() != "") || (cfg.TLSListen != "" && g.TLSAddr() != "") {
			return g
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("gateway did not start listening")
	return nil
}

func dialAndReadAll(t *testing.T, addr string, payload []byte) string {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	return string(got)
}

func TestGatewayTLSRealClientHello(t *testing.T) {
	backend := echoBackend(t)
	dialer := &fakeDialer{backend: backend.Addr().String()}
	g := startGateway(t, GatewayConfig{
		TLSListen: "127.0.0.1:0",
		Direct:    dialer,
		Policy:    directPolicy(),
	})
	hello := buildClientHello(t, "api.example.test")
	payload := append(append([]byte(nil), hello...), []byte("ping")...)
	if got := dialAndReadAll(t, g.TLSAddr(), payload); got != string(payload) {
		t.Fatalf("echo=%q, want full ClientHello+payload echoed", got)
	}
	if targets := dialer.dialed(); len(targets) != 1 || targets[0] != "api.example.test:443" {
		t.Fatalf("dialed=%v, want [api.example.test:443]", targets)
	}
	if snap := g.Snapshot(); snap.SniffOK != 1 || snap.Relayed != 1 {
		t.Fatalf("snapshot=%+v, want SniffOK=1 Relayed=1", snap)
	}
}

func TestGatewayHTTPHostPortIgnored(t *testing.T) {
	backend := echoBackend(t)
	dialer := &fakeDialer{backend: backend.Addr().String()}
	g := startGateway(t, GatewayConfig{
		HTTPListen: "127.0.0.1:0",
		Direct:     dialer,
		Policy:     directPolicy(),
	})
	payload := []byte("GET /index HTTP/1.1\r\nHost: example.com:9095\r\n\r\nbody-bytes")
	if got := dialAndReadAll(t, g.HTTPAddr(), payload); got != string(payload) {
		t.Fatalf("echo=%q, want %q", got, payload)
	}
	if targets := dialer.dialed(); len(targets) != 1 || targets[0] != "example.com:80" {
		t.Fatalf("dialed=%v, want [example.com:80] (Host port ignored)", targets)
	}
}

func TestGatewayHintFallbackForNoise(t *testing.T) {
	backend := echoBackend(t)
	dialer := &fakeDialer{backend: backend.Addr().String()}
	hints := hint.NewStore(0)
	hints.Add(net.ParseIP("127.0.0.1"), "g.whatsapp.net")
	g := startGateway(t, GatewayConfig{
		TLSListen:   "127.0.0.1:0",
		Direct:      dialer,
		Policy:      directPolicy(),
		Hints:       hints,
		PeekTimeout: 500 * time.Millisecond,
	})
	// WhatsApp Noise handshake head: no SNI, no Host.
	payload := []byte{0x45, 0x44, 0x00, 0x01, 0xaa, 0xbb, 0xcc, 0xdd}
	if got := dialAndReadAll(t, g.TLSAddr(), payload); got != string(payload) {
		t.Fatalf("echo=%q, want Noise bytes relayed via hint", got)
	}
	if targets := dialer.dialed(); len(targets) != 1 || targets[0] != "g.whatsapp.net:443" {
		t.Fatalf("dialed=%v, want [g.whatsapp.net:443] (hint fallback)", targets)
	}
	if snap := g.Snapshot(); snap.HintHit != 1 || snap.SniffOK != 0 {
		t.Fatalf("snapshot=%+v, want HintHit=1 SniffOK=0", snap)
	}
}

func TestGatewayHintMissDrops(t *testing.T) {
	dialer := &fakeDialer{backend: "127.0.0.1:1"}
	g := startGateway(t, GatewayConfig{
		TLSListen:   "127.0.0.1:0",
		Direct:      dialer,
		Policy:      directPolicy(),
		PeekTimeout: 500 * time.Millisecond,
	})
	conn, err := net.Dial("tcp", g.TLSAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte{0x45, 0x44, 0x00, 0x01, 0xaa, 0xbb})
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected close for sniff+hint failure (no guessing)")
	}
	if len(dialer.dialed()) != 0 {
		t.Fatal("hint miss caused an upstream dial")
	}
	if snap := g.Snapshot(); snap.NoHost != 1 || snap.HintMiss != 1 {
		t.Fatalf("snapshot=%+v, want NoHost=1 HintMiss=1", snap)
	}
}

func TestGatewaySelfConnectBlocked(t *testing.T) {
	defer egress.ResetGatewayRegistry()
	dialer := &fakeDialer{backend: "127.0.0.1:1"}
	g := startGateway(t, GatewayConfig{
		TLSListen:   "127.0.0.1:0",
		Direct:      dialer,
		Policy:      directPolicy(),
		GatewayIP:   net.ParseIP("203.0.113.10"),
		GatewayHost: "gw.example.test",
	})
	// SNI is the gateway's own hostname.
	hello := buildClientHello(t, "gw.example.test")
	conn, err := net.Dial("tcp", g.TLSAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(hello)
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected close for gateway-host SNI")
	}
	// SNI is the gateway's own IP literal.
	helloIP := buildClientHello(t, "203.0.113.10")
	conn2, err := net.Dial("tcp", g.TLSAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	_ = conn2.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn2.Write(helloIP)
	if _, err := conn2.Read(buf); err == nil {
		t.Fatal("expected close for gateway-IP SNI")
	}
	if len(dialer.dialed()) != 0 {
		t.Fatalf("self target dialed: %v", dialer.dialed())
	}
	if snap := g.Snapshot(); snap.SelfBlocked != 2 {
		t.Fatalf("snapshot=%+v, want SelfBlocked=2", snap)
	}
}

func TestGatewayLoopbackHostBlocked(t *testing.T) {
	dialer := &fakeDialer{backend: "127.0.0.1:1"}
	g := startGateway(t, GatewayConfig{
		HTTPListen: "127.0.0.1:0",
		Direct:     dialer,
		Policy:     directPolicy(),
	})
	conn, err := net.Dial("tcp", g.HTTPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	// Host: 127.0.0.1:9095 — port ignored AND loopback blocked.
	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: 127.0.0.1:9095\r\n\r\n"))
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected close for loopback Host")
	}
	if len(dialer.dialed()) != 0 {
		t.Fatal("loopback target dialed")
	}
	if snap := g.Snapshot(); snap.SelfBlocked != 1 {
		t.Fatalf("snapshot=%+v, want SelfBlocked=1", snap)
	}
}

func TestGatewayACMEChallenge(t *testing.T) {
	dialer := &fakeDialer{backend: "127.0.0.1:1"}
	acme := NewACMEChallenges()
	if err := acme.Set("tok-123_ABC", "tok-123_ABC.key-auth"); err != nil {
		t.Fatal(err)
	}
	g := startGateway(t, GatewayConfig{
		HTTPListen: "127.0.0.1:0",
		Direct:     dialer,
		Policy:     directPolicy(),
		ACME:       acme,
	})
	conn, err := net.Dial("tcp", g.HTTPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("GET /.well-known/acme-challenge/tok-123_ABC HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp), "200 OK") || !strings.HasSuffix(string(resp), "tok-123_ABC.key-auth") {
		t.Fatalf("ACME response=%q, want 200 + key authorization", resp)
	}
	if len(dialer.dialed()) != 0 {
		t.Fatal("ACME challenge caused an upstream dial")
	}
	if snap := g.Snapshot(); snap.ACME != 1 {
		t.Fatalf("snapshot=%+v, want ACME=1", snap)
	}
}

// TestGatewayACMEChallengeBypassesClientCIDR is the regression test
// for gateway renewal: the Let's Encrypt validator connects from an
// arbitrary public IP, never from the transparent-proxy client
// range, so its challenge request must be answered even when the
// client allowlist would deny it. Ordinary traffic from the same
// denied client must still be dropped.
func TestGatewayACMEChallengeBypassesClientCIDR(t *testing.T) {
	dialer := &fakeDialer{backend: "127.0.0.1:1"}
	acme := NewACMEChallenges()
	if err := acme.Set("tok-123_ABC", "tok-123_ABC.key-auth"); err != nil {
		t.Fatal(err)
	}
	_, allowed, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	g := startGateway(t, GatewayConfig{
		HTTPListen:  "127.0.0.1:0",
		Direct:      dialer,
		Policy:      directPolicy(),
		ACME:        acme,
		ClientCIDRs: []*net.IPNet{allowed},
	})
	// The test dials from 127.0.0.1, which 10.0.0.0/8 denies.
	conn, err := net.Dial("tcp", g.HTTPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("GET /.well-known/acme-challenge/tok-123_ABC HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp), "200 OK") || !strings.HasSuffix(string(resp), "tok-123_ABC.key-auth") {
		t.Fatalf("ACME response from denied client=%q, want 200 + key authorization", resp)
	}
	if snap := g.Snapshot(); snap.ACME != 1 || snap.ClientDenied != 0 {
		t.Fatalf("snapshot=%+v, want ACME=1 and no ClientDenied for the challenge", snap)
	}
	// The same denied client asking for anything else is dropped.
	conn2, err := net.Dial("tcp", g.HTTPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	_ = conn2.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn2.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	buf := make([]byte, 64)
	if _, err := conn2.Read(buf); err == nil {
		t.Fatal("expected close for non-ACME request from denied client")
	}
	if snap := g.Snapshot(); snap.ClientDenied != 1 {
		t.Fatalf("snapshot=%+v, want ClientDenied=1 for the non-ACME request", snap)
	}
}

// TestGatewayACMEChallengeFromSpool covers the cross-process lane:
// the certbot auth hook writes <Dir>/<token> and the Gateway
// answers it without any in-memory Set, which is how renewal
// works when certbot runs outside the Gateway process.
func TestGatewayACMEChallengeFromSpool(t *testing.T) {
	dialer := &fakeDialer{backend: "127.0.0.1:1"}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "spool-tok"), []byte("spool-tok.key-auth"), 0o600); err != nil {
		t.Fatal(err)
	}
	acme := NewACMEChallenges()
	acme.Dir = dir
	g := startGateway(t, GatewayConfig{
		HTTPListen: "127.0.0.1:0",
		Direct:     dialer,
		Policy:     directPolicy(),
		ACME:       acme,
	})
	conn, err := net.Dial("tcp", g.HTTPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("GET /.well-known/acme-challenge/spool-tok HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp), "200 OK") || !strings.HasSuffix(string(resp), "spool-tok.key-auth") {
		t.Fatalf("ACME spool response=%q, want 200 + key authorization", resp)
	}
	// Unknown tokens still 404, and a traversal token never names
	// a file outside the spool directory.
	if _, ok := acme.Get("no-such-token"); ok {
		t.Fatal("Get must miss for an unregistered token")
	}
	if _, ok := acme.Get("../nope"); ok {
		t.Fatal("Get must reject a token that escapes the spool directory")
	}
	if snap := g.Snapshot(); snap.ACME != 1 {
		t.Fatalf("snapshot=%+v, want ACME=1", snap)
	}
}

// TestGatewayACMEChallengeFromWebroot covers the P6 webroot lane:
// after EnsureWebroot, certbot itself writes
// <WebrootDir>/.well-known/acme-challenge/<token> and the Gateway
// answers it on :80 — the renewal runs with no service stopped.
func TestGatewayACMEChallengeFromWebroot(t *testing.T) {
	dialer := &fakeDialer{backend: "127.0.0.1:1"}
	webroot := t.TempDir()
	challengeDir := filepath.Join(webroot, ".well-known", "acme-challenge")
	if err := os.MkdirAll(challengeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(challengeDir, "webroot-tok"), []byte("webroot-tok.key-auth"), 0o644); err != nil {
		t.Fatal(err)
	}
	acme := NewACMEChallenges()
	acme.Dir = ""
	acme.WebrootDir = webroot
	g := startGateway(t, GatewayConfig{
		HTTPListen: "127.0.0.1:0",
		Direct:     dialer,
		Policy:     directPolicy(),
		ACME:       acme,
	})
	conn, err := net.Dial("tcp", g.HTTPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("GET /.well-known/acme-challenge/webroot-tok HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp), "200 OK") || !strings.HasSuffix(string(resp), "webroot-tok.key-auth") {
		t.Fatalf("ACME webroot response=%q, want 200 + key authorization", resp)
	}
	if _, ok := acme.Get("../nope"); ok {
		t.Fatal("Get must reject a token that escapes the webroot directory")
	}
	if snap := g.Snapshot(); snap.ACME != 1 {
		t.Fatalf("snapshot=%+v, want ACME=1", snap)
	}
}

func TestGatewayPolicyReject(t *testing.T) {
	dialer := &fakeDialer{backend: "127.0.0.1:1"}
	g := startGateway(t, GatewayConfig{
		TLSListen: "127.0.0.1:0",
		Direct:    dialer,
		Policy:    fakePolicy{decision: policy.Decision{Action: "REJECT", Rule: "block"}},
	})
	hello := buildClientHello(t, "blocked.example.test")
	conn, err := net.Dial("tcp", g.TLSAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(hello)
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected close for REJECT decision")
	}
	if len(dialer.dialed()) != 0 {
		t.Fatal("REJECT decision dialed")
	}
	if snap := g.Snapshot(); snap.PolicyDenied != 1 {
		t.Fatalf("snapshot=%+v, want PolicyDenied=1", snap)
	}
}

func TestGatewayRegistryEgressSelection(t *testing.T) {
	backend := echoBackend(t)
	nodeDialer := &fakeDialer{backend: backend.Addr().String()}
	directDialer := &fakeDialer{backend: "127.0.0.1:1"}
	reg := egress.NewRegistry()
	if err := reg.Register("node1", nodeDialer); err != nil {
		t.Fatal(err)
	}
	g := startGateway(t, GatewayConfig{
		TLSListen: "127.0.0.1:0",
		Direct:    directDialer,
		Registry:  reg,
		Policy:    fakePolicy{decision: policy.Decision{Action: "node1", Rule: "proxy"}},
	})
	hello := buildClientHello(t, "api.example.test")
	payload := append(append([]byte(nil), hello...), []byte("ping")...)
	if got := dialAndReadAll(t, g.TLSAddr(), payload); got != string(payload) {
		t.Fatalf("echo=%q, want relay via node1 dialer", got)
	}
	if len(nodeDialer.dialed()) != 1 || nodeDialer.dialed()[0] != "api.example.test:443" {
		t.Fatalf("node1 dialed=%v, want [api.example.test:443]", nodeDialer.dialed())
	}
	if len(directDialer.dialed()) != 0 {
		t.Fatal("direct dialer used despite node1 decision")
	}
}

func TestGatewayDefaultClientCIDR(t *testing.T) {
	// D19: an empty ClientCIDRs defaults to the transparent-proxy
	// range 172.22.0.0/16 at construction instead of allowing all.
	g, err := NewGateway(GatewayConfig{
		TLSListen: "127.0.0.1:0",
		Direct:    &fakeDialer{backend: "127.0.0.1:1"},
		Policy:    directPolicy(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if len(g.cfg.ClientCIDRs) != 1 || g.cfg.ClientCIDRs[0].String() != "172.22.0.0/16" {
		t.Fatalf("ClientCIDRs = %v, want [172.22.0.0/16]", g.cfg.ClientCIDRs)
	}
	if !g.clientAllowed(net.ParseIP("172.22.9.9")) || g.clientAllowed(net.ParseIP("127.0.0.1")) {
		t.Fatal("default CIDR must admit 172.22.0.0/16 and deny loopback")
	}
	// A live gateway with the default denies a loopback client.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.Serve(ctx)
	for i := 0; i < 200 && g.TLSAddr() == ""; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if g.TLSAddr() == "" {
		t.Fatal("gateway did not start listening")
	}
	conn, err := net.Dial("tcp", g.TLSAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(buildClientHello(t, "api.example.test"))
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected close for a client outside the default CIDR")
	}
	if snap := g.Snapshot(); snap.ClientDenied != 1 {
		t.Fatalf("snapshot=%+v, want ClientDenied=1", snap)
	}
}

func TestGatewayPolicyErrorCountedAndLogged(t *testing.T) {
	// D23: an unresolvable category still drops the connection
	// (fail-closed, unchanged), but the drop is now counted AND
	// logged instead of silent.
	var mu sync.Mutex
	var logs []string
	logf := func(format string, args ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(format, args...))
		mu.Unlock()
	}
	g := startGateway(t, GatewayConfig{
		TLSListen: "127.0.0.1:0",
		Direct:    &fakeDialer{backend: "127.0.0.1:1"},
		Policy:    fakePolicy{decision: policy.Decision{Action: "", Rule: "DOMAIN-SUFFIX,bad.example,Nope", Err: errors.New(`policy "Nope" references unknown exit or category "Nope"`)}},
		Logf:      logf,
	})
	conn, err := net.Dial("tcp", g.TLSAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(buildClientHello(t, "bad.example"))
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected close for an unresolvable policy decision")
	}
	if snap := g.Snapshot(); snap.PolicyDenied != 1 {
		t.Fatalf("snapshot=%+v, want PolicyDenied=1", snap)
	}
	mu.Lock()
	joined := strings.Join(logs, "\n")
	mu.Unlock()
	if !strings.Contains(joined, "unresolvable policy") || !strings.Contains(joined, "bad.example") || !strings.Contains(joined, "dropping") {
		t.Fatalf("logs=%q, want the unresolvable-policy drop line", joined)
	}
}

func TestGatewayEmptyActionDropsFailClosed(t *testing.T) {
	// N2: an empty policy action must NOT fall back to DIRECT —
	// the connection is dropped, counted in PolicyDenied and
	// logged, so a misconfigured default can never silently
	// send traffic out unproxied.
	backend := echoBackend(t)
	dialer := &fakeDialer{backend: backend.Addr().String()}
	var mu sync.Mutex
	var logs []string
	logf := func(format string, args ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(format, args...))
		mu.Unlock()
	}
	g := startGateway(t, GatewayConfig{
		TLSListen: "127.0.0.1:0",
		Direct:    dialer,
		Policy:    fakePolicy{decision: policy.Decision{Action: "", Rule: "FINAL"}},
		Logf:      logf,
	})
	conn, err := net.Dial("tcp", g.TLSAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(buildClientHello(t, "api.example.test"))
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected close for an empty policy action (fail-closed, no DIRECT fallback)")
	}
	if len(dialer.dialed()) != 0 {
		t.Fatal("empty action dialed DIRECT despite fail-closed")
	}
	if snap := g.Snapshot(); snap.PolicyDenied != 1 || snap.PolicyFallback != 0 {
		t.Fatalf("snapshot=%+v, want PolicyDenied=1 PolicyFallback=0", snap)
	}
	mu.Lock()
	joined := strings.Join(logs, "\n")
	mu.Unlock()
	if !strings.Contains(joined, "empty policy action") || !strings.Contains(joined, "fail-closed") || !strings.Contains(joined, "api.example.test") {
		t.Fatalf("logs=%q, want the fail-closed drop line", joined)
	}
}

func TestGatewayUnknownEgressDropsFailClosed(t *testing.T) {
	// N2: an egress name the registry does not know must NOT
	// fall back to DIRECT — the connection is dropped, counted
	// in PolicyDenied and logged. This is the acceptance
	// failure: the daemon had no dialer for "test1" and the
	// traffic silently went direct.
	backend := echoBackend(t)
	dialer := &fakeDialer{backend: backend.Addr().String()}
	var mu sync.Mutex
	var logs []string
	logf := func(format string, args ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(format, args...))
		mu.Unlock()
	}
	g := startGateway(t, GatewayConfig{
		TLSListen: "127.0.0.1:0",
		Direct:    dialer,
		Policy:    fakePolicy{decision: policy.Decision{Action: "ghost", Rule: "FINAL"}},
		Logf:      logf,
	})
	conn, err := net.Dial("tcp", g.TLSAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(buildClientHello(t, "api.example.test"))
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected close for an unknown egress (fail-closed, no DIRECT fallback)")
	}
	if len(dialer.dialed()) != 0 {
		t.Fatal("unknown egress dialed DIRECT despite fail-closed")
	}
	if snap := g.Snapshot(); snap.PolicyDenied != 1 || snap.PolicyFallback != 0 {
		t.Fatalf("snapshot=%+v, want PolicyDenied=1 PolicyFallback=0", snap)
	}
	mu.Lock()
	joined := strings.Join(logs, "\n")
	mu.Unlock()
	if !strings.Contains(joined, "unknown egress") || !strings.Contains(joined, "ghost") || !strings.Contains(joined, "fail-closed") {
		t.Fatalf("logs=%q, want the unknown-egress fail-closed line", joined)
	}
}

func TestGatewayClientCIDRDenied(t *testing.T) {
	dialer := &fakeDialer{backend: "127.0.0.1:1"}
	_, allowed, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	g := startGateway(t, GatewayConfig{
		TLSListen:   "127.0.0.1:0",
		Direct:      dialer,
		Policy:      directPolicy(),
		ClientCIDRs: []*net.IPNet{allowed},
	})
	conn, err := net.Dial("tcp", g.TLSAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(buildClientHello(t, "api.example.test"))
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected close for non-allowed client CIDR")
	}
	if snap := g.Snapshot(); snap.ClientDenied != 1 {
		t.Fatalf("snapshot=%+v, want ClientDenied=1", snap)
	}
}

func TestGatewayConcurrencyLimit(t *testing.T) {
	// Dialer that holds the upstream open forever: the first
	// connection occupies the single slot.
	held := make(chan net.Conn, 1)
	blocking := &pipeDialer{held: held}
	g := startGateway(t, GatewayConfig{
		TLSListen: "127.0.0.1:0",
		Direct:    blocking,
		Policy:    directPolicy(),
		MaxConns:  1,
	})
	first, err := net.Dial("tcp", g.TLSAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	_ = first.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = first.Write(buildClientHello(t, "one.example.test"))
	select {
	case <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("first connection never reached the dialer")
	}
	// Second connection must be refused at once, not queued.
	second, err := net.Dial("tcp", g.TLSAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	_ = second.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = second.Write(buildClientHello(t, "two.example.test"))
	buf := make([]byte, 64)
	if _, err := second.Read(buf); err == nil {
		t.Fatal("expected immediate close over the concurrency limit")
	}
	if snap := g.Snapshot(); snap.OverLimit != 1 {
		t.Fatalf("snapshot=%+v, want OverLimit=1", snap)
	}
}

// pipeDialer returns one end of a net.Pipe and hands the other end
// to the test; nothing is ever written on it.
type pipeDialer struct {
	held chan net.Conn
}

func (d *pipeDialer) DialContext(_ context.Context, _ string) (net.Conn, error) {
	a, b := net.Pipe()
	d.held <- b
	return a, nil
}

// TestGatewayHasNoSecondWatchdogOrBadCache (D11/D12): the gateway
// must NOT wrap the dialed connection in its own first-byte
// watchdog and must NOT pre-check a gateway-level bad-target cache
// — both live only in the SOCKS5 dialer now (5gpn-next). A silent
// upstream is therefore left alone by the gateway (the relay runs;
// the client just sees no first byte), and a second attempt at the
// same target dials again instead of fast-failing.
func TestGatewayHasNoSecondWatchdogOrBadCache(t *testing.T) {
	held := make(chan net.Conn, 10)
	counting := &countPipeDialer{held: held}
	// Drain whatever the gateway writes to the held pipe ends so
	// the relay never blocks on a net.Pipe write.
	go func() {
		for b := range held {
			go func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }(b)
		}
	}()
	g := startGateway(t, GatewayConfig{
		TLSListen:   "127.0.0.1:0",
		Direct:      counting,
		Policy:      directPolicy(),
		PeekTimeout: 500 * time.Millisecond,
	})
	hello := buildClientHello(t, "slow.example.test")
	for i := 0; i < 2; i++ {
		conn, err := net.Dial("tcp", g.TLSAddr())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
		_, _ = conn.Write(hello)
		buf := make([]byte, 64)
		_, err = conn.Read(buf)
		conn.Close()
		// The gateway must not have closed the connection: the
		// read must time out (silence), not return EOF.
		if err == nil {
			t.Fatalf("attempt %d: unexpected bytes from a silent upstream", i+1)
		}
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("attempt %d: read err = %v, want a timeout (gateway must not close a silent upstream)", i+1, err)
		}
	}
	// Both attempts dialed: no gateway-level bad-target precheck
	// fast-failed the second one.
	if n := counting.count(); n != 2 {
		t.Fatalf("dial count=%d, want 2 (no gateway-level bad cache)", n)
	}
	if snap := g.Snapshot(); snap.FirstByteTimeout != 0 || snap.BadTargetHit != 0 {
		t.Fatalf("snapshot=%+v, want FirstByteTimeout=0 BadTargetHit=0 (retained counters, gateway no longer counts them)", snap)
	}
}

type countPipeDialer struct {
	mu   sync.Mutex
	n    int
	held chan net.Conn
}

func (d *countPipeDialer) DialContext(_ context.Context, _ string) (net.Conn, error) {
	d.mu.Lock()
	d.n++
	d.mu.Unlock()
	a, b := net.Pipe()
	d.held <- b
	return a, nil
}

func (d *countPipeDialer) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.n
}

// buildClientHello builds a minimal TLS ClientHello record carrying
// SNI host. (Moved here from the deleted sniproxy_test.go: the
// gateway tests still need it; the sniproxy tests that used it
// were retired with the sniproxy config generator.)
func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

func TestGatewayDeniedClientClosesWithoutSniffing(t *testing.T) {
	// D3 (5gpn-next): the allowlist runs before sniffing, so a
	// denied source is closed at once instead of occupying a
	// peek reader for the peek timeout (8s after D1). The
	// client sends nothing; the close must arrive far sooner
	// than the peek budget.
	g := startGateway(t, GatewayConfig{
		TLSListen:   "127.0.0.1:0",
		ClientCIDRs: []*net.IPNet{mustCIDR("10.0.0.0/8")},
		Direct:      &fakeDialer{backend: "127.0.0.1:1"},
		Policy:      directPolicy(),
		PeekTimeout: 8 * time.Second,
	})
	conn, err := net.Dial("tcp", g.TLSAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("denied connection stayed open")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("denied client closed after %v, want it closed without waiting out the peek timeout", elapsed)
	}
	if snap := g.Snapshot(); snap.ClientDenied != 1 {
		t.Fatalf("snapshot=%+v, want ClientDenied=1", snap)
	}
}

func TestGatewayDeniedClientACMEStillAnswered(t *testing.T) {
	// D3 exception: a denied :80 client that IS the ACME
	// validator (arbitrary public IP) still gets its challenge
	// answered; a denied client that is not ACME gets nothing.
	challenges := NewACMEChallenges()
	if err := challenges.Set("abcDEF-123_456", "test-key-authorization"); err != nil {
		t.Fatal(err)
	}
	g := startGateway(t, GatewayConfig{
		HTTPListen:  "127.0.0.1:0",
		ClientCIDRs: []*net.IPNet{mustCIDR("10.0.0.0/8")},
		ACME:        challenges,
		Direct:      &fakeDialer{backend: "127.0.0.1:1"},
		Policy:      directPolicy(),
	})
	resp := dialAndReadAll(t, g.HTTPAddr(), []byte("GET /.well-known/acme-challenge/abcDEF-123_456 HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	if !strings.Contains(resp, "200 OK") || !strings.Contains(resp, "test-key-authorization") {
		t.Fatalf("ACME response=%q, want 200 with the key authorization", resp)
	}
	if snap := g.Snapshot(); snap.ClientDenied != 0 || snap.ACME != 1 {
		t.Fatalf("snapshot=%+v, want ClientDenied=0 ACME=1 (challenge admitted, not denied)", snap)
	}
	// A denied non-ACME request gets no answer at all.
	conn, err := net.Dial("tcp", g.HTTPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("denied non-ACME connection was answered")
	}
}

func TestGatewayDialFailureLogHasClientDurationClass(t *testing.T) {
	// D20: the dial-failure line must carry the client IP, the
	// dial duration and the error class, so the next failure is
	// locatable from the log alone.
	var mu sync.Mutex
	var logs []string
	logf := func(format string, args ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(format, args...))
		mu.Unlock()
	}
	g := startGateway(t, GatewayConfig{
		TLSListen: "127.0.0.1:0",
		Direct:    &fakeDialer{backend: "127.0.0.1:1"}, // refused
		Policy:    directPolicy(),
		Logf:      logf,
	})
	conn, err := net.Dial("tcp", g.TLSAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(buildClientHello(t, "api.example.test"))
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected close for a dead exit dial")
	}
	mu.Lock()
	joined := strings.Join(logs, "\n")
	mu.Unlock()
	for _, want := range []string{"client=127.0.0.1", "dial_ms=", "class=refused", "attempts=1"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("logs=%q, want the dial-failure line to contain %q", joined, want)
		}
	}
}

func TestGatewayDialSuccessCountsLatency(t *testing.T) {
	// D20: a successful dial feeds DialOK / DialMsTotal, so
	// 5gpn-ctl can show the dial latency distribution (and a
	// slow-but-working path is distinguishable from a dead one).
	backend := echoBackend(t)
	dialer := &fakeDialer{backend: backend.Addr().String()}
	g := startGateway(t, GatewayConfig{
		TLSListen: "127.0.0.1:0",
		Direct:    dialer,
		Policy:    directPolicy(),
	})
	hello := buildClientHello(t, "api.example.test")
	payload := append(append([]byte(nil), hello...), []byte("ping")...)
	if got := dialAndReadAll(t, g.TLSAddr(), payload); got != string(payload) {
		t.Fatalf("echo=%q, want full ClientHello+payload echoed", got)
	}
	if snap := g.Snapshot(); snap.DialOK != 1 || snap.DialMsTotal < 0 {
		t.Fatalf("snapshot=%+v, want DialOK=1 DialMsTotal>=0", snap)
	}
}

func buildClientHello(t testing.TB, host string) []byte {
	t.Helper()
	sni := append([]byte{0, byte(len(host) + 3), 0, 0, byte(len(host))}, host...)
	ext := append([]byte{0, 0, 0, byte(len(sni))}, sni...)
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0, 0, byte(len(ext)))
	body = append(body, ext...)
	hello := append([]byte{1, 0, 0, byte(len(body))}, body...)
	record := []byte{0x16, 0x03, 0x01, byte(len(hello) >> 8), byte(len(hello))}
	return append(record, hello...)
}

func TestGatewayDialFailureIsCountedAndLogged(t *testing.T) {
	// N2-2(d): a dead exit used to fail silently — only the
	// DialErrors counter moved, so a dead exit looked exactly
	// like a healthy one in the logs. The failure must be
	// logged with the target, the decided egress and the error.
	var mu sync.Mutex
	var logs []string
	logf := func(format string, args ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(format, args...))
		mu.Unlock()
	}
	deadDialer := &fakeDialer{backend: "127.0.0.1:1"} // nothing listens: refused
	reg := egress.NewRegistry()
	if err := reg.Register("node1", deadDialer); err != nil {
		t.Fatal(err)
	}
	g := startGateway(t, GatewayConfig{
		TLSListen: "127.0.0.1:0",
		Direct:    &fakeDialer{backend: "127.0.0.1:1"},
		Registry:  reg,
		Policy:    fakePolicy{decision: policy.Decision{Action: "node1", Rule: "DOMAIN-SUFFIX,api.example.test"}},
		Logf:      logf,
	})
	conn, err := net.Dial("tcp", g.TLSAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(buildClientHello(t, "api.example.test"))
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected close for a dead exit dial")
	}
	if snap := g.Snapshot(); snap.DialErrors != 1 {
		t.Fatalf("snapshot=%+v, want DialErrors=1", snap)
	}
	mu.Lock()
	joined := strings.Join(logs, "\n")
	mu.Unlock()
	for _, want := range []string{"dial", "api.example.test:443", "node1", "connection refused"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("logs=%q, want the dial-failure line to contain %q", joined, want)
		}
	}
}

// A dial failure for a recently-dead target is counted but NOT
// logged: the failure that marked the target dead was already
// logged, and retries to it (mostly external scanners hitting the
// gateway's own IP) otherwise flood the journal — ~90% of
// dial-failure lines were recently-dead. The DialErrors counter
// still moves so the failure rate stays visible in stats.
func TestGatewayRecentlyDeadDialFailureIsCountedNotLogged(t *testing.T) {
	var mu sync.Mutex
	var logs []string
	logf := func(format string, args ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(format, args...))
		mu.Unlock()
	}
	reg := egress.NewRegistry()
	if err := reg.Register("node1", &recentlyDeadDialer{}); err != nil {
		t.Fatal(err)
	}
	g := startGateway(t, GatewayConfig{
		TLSListen: "127.0.0.1:0",
		Direct:    &fakeDialer{backend: "127.0.0.1:1"},
		Registry:  reg,
		Policy:    fakePolicy{decision: policy.Decision{Action: "node1", Rule: "DOMAIN-SUFFIX,api.example.test"}},
		Logf:      logf,
	})
	conn, err := net.Dial("tcp", g.TLSAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(buildClientHello(t, "api.example.test"))
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected close for a dead exit dial")
	}
	if snap := g.Snapshot(); snap.DialErrors != 1 {
		t.Fatalf("snapshot=%+v, want DialErrors=1", snap)
	}
	mu.Lock()
	joined := strings.Join(logs, "\n")
	mu.Unlock()
	if strings.Contains(joined, `dial "api.example.test:443"`) {
		t.Fatalf("logs=%q, want no dial-failure line for a recently-dead target", joined)
	}
}

// recentlyDeadDialer fails every dial as a recently-dead target,
// the way the bad-target cache reports a target it just marked.
type recentlyDeadDialer struct{}

func (d *recentlyDeadDialer) DialContext(_ context.Context, target string) (net.Conn, error) {
	return nil, fmt.Errorf("%w: %s", egress.ErrRecentlyDead, target)
}

// P1: a bare proxy decision whose egress is DIRECT is dialled
// straight out by the gateway (pickDialer), not dropped as an
// unknown exit — DoT synthesised the domain to the gateway, the
// gateway still dials it direct.
func TestGatewayBareProxyViaDirectEgress(t *testing.T) {
	backend := echoBackend(t)
	dialer := &fakeDialer{backend: backend.Addr().String()}
	g := startGateway(t, GatewayConfig{
		TLSListen: "127.0.0.1:0",
		Direct:    dialer,
		Policy:    fakePolicy{decision: policy.Decision{Action: "proxy", Egress: "DIRECT", Rule: "DOMAIN-SUFFIX,dl.google.com,proxy"}},
	})
	hello := buildClientHello(t, "dl.google.com")
	payload := append(append([]byte(nil), hello...), []byte("ping")...)
	if got := dialAndReadAll(t, g.TLSAddr(), payload); got != string(payload) {
		t.Fatalf("echo=%q, want full ClientHello+payload echoed (proxy/DIRECT must relay)", got)
	}
	if got := dialer.dialed(); len(got) != 1 || got[0] != "dl.google.com:443" {
		t.Fatalf("dialed = %v, want [dl.google.com:443]", got)
	}
}

func TestDialObserverFailureAndPreDialDrop(t *testing.T) {
	var mu sync.Mutex
	var observations []int64
	g := startObservedGateway(t, GatewayConfig{
		TLSListen: "127.0.0.1:0", Direct: &fakeDialer{backend: "invalid-address"}, Policy: directPolicy(),
	}, func(ok bool, ms int64) {
		mu.Lock()
		defer mu.Unlock()
		if ok {
			t.Error("unexpected successful dial")
		}
		observations = append(observations, ms)
	})
	for _, host := range []string{"127.0.0.1", "example.com"} {
		dialAndReadAll(t, g.TLSAddr(), buildClientHello(t, host))
	}
	mu.Lock()
	defer mu.Unlock()
	if s := g.Snapshot(); s.SelfBlocked != 1 || s.DialErrors != 1 || len(observations) != 1 || observations[0] < 0 {
		t.Fatalf("snapshot=%+v, observations=%v", s, observations)
	}
	total, b := g.DialQuality()
	if total.Total != 1 || b.Routes["DIRECT"].Failed != 1 || b.Sources["other"].Total != 1 {
		t.Fatal(total, b)
	}
}

func TestDirectRegistryReload(t *testing.T) {
	r := egress.NewRegistry()
	a, b := &fakeDialer{backend: "first"}, &fakeDialer{backend: "second"}
	if err := r.Register(egress.Direct, a); err != nil {
		t.Fatal(err)
	}
	g, err := NewGateway(GatewayConfig{TLSListen: "127.0.0.1:0", Registry: r})
	if err != nil {
		t.Fatal(err)
	}
	dec := policy.Decision{Action: "DIRECT"}
	if g.pickDialer(dec, "example.com") != a {
		t.Fatal("did not use initial registry")
	}
	if err := r.Replace(egress.Direct, b); err != nil {
		t.Fatal(err)
	}
	if g.pickDialer(dec, "example.com") != b {
		t.Fatal("stale DIRECT after reload")
	}
}

func TestDialPartitions(t *testing.T) {
	for ip, want := range map[string]string{"172.22.1.2": "client", "::ffff:172.22.0.5": "client", "8.8.8.8": "public", "127.0.0.1": "other", "10.1.1.1": "other"} {
		if sourceGroup(net.ParseIP(ip)) != want {
			t.Error(ip)
		}
	}
	for _, tc := range []struct{ act, exit, want string }{{"proxy", "DIRECT", "DIRECT"}, {"proxy", "hk", "hk"}, {"DIRECT", "", "DIRECT"}, {"hk", "", "hk"}} {
		if got := dialRoute(policy.Decision{Action: tc.act, Egress: tc.exit}); got != tc.want {
			t.Fatal(got, tc)
		}
	}
}
