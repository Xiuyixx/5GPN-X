package monitor

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeSOCKS5 is a minimal SOCKS5 server for tests: greeting +
// CONNECT, then it dials the requested target itself and relays.
// With refuse=true it answers CONNECT with rep=0x05 (refused).
type fakeSOCKS5 struct {
	ln     net.Listener
	refuse bool
}

func newFakeSOCKS5(t *testing.T, refuse bool) *fakeSOCKS5 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSOCKS5{ln: ln, refuse: refuse}
	go f.serve()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *fakeSOCKS5) addr() string { return f.ln.Addr().String() }

func (f *fakeSOCKS5) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeSOCKS5) handle(c net.Conn) {
	defer c.Close()
	// Greeting: VER, NMETHODS, METHODS.
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	n := int(hdr[1])
	if _, err := io.CopyN(io.Discard, c, int64(n)); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	// CONNECT request.
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	if req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = string(b)
	default:
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(c, portBytes); err != nil {
		return
	}
	port := int(portBytes[0])<<8 | int(portBytes[1])
	if f.refuse {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	target, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprint(port)), 2*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(target, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, target); done <- struct{}{} }()
	<-done
}

func TestDialEndToEndRequiresHTTPResponse(t *testing.T) {
	// An HTTP server behind the fake bridge: EndToEnd must read a
	// real response, not stop at CONNECT success.
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer httpSrv.Close()
	hostport := strings.TrimPrefix(httpSrv.URL, "http://")
	bridge := newFakeSOCKS5(t, false)

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	el, err := dialEndToEnd(ctx, bridge.addr(), hostport, "/generate_204")
	if err != nil {
		t.Fatalf("end-to-end probe failed: %v", err)
	}
	if el <= 0 {
		t.Fatal("probe latency must be positive")
	}
}

func TestDialEndToEndRefusedConnectFails(t *testing.T) {
	// The bridge refuses CONNECT: the probe must fail even though
	// the bridge itself is reachable.
	bridge := newFakeSOCKS5(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if _, err := dialEndToEnd(ctx, bridge.addr(), "127.0.0.1:80", "/generate_204"); err == nil {
		t.Fatal("refused CONNECT must fail the end-to-end probe")
	}
}

func TestDialBridgeGreeting(t *testing.T) {
	bridge := newFakeSOCKS5(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if _, err := dialProbe(ctx, Target{Addr: bridge.addr(), Socks5: true, Kind: ProbeKindBridge}); err != nil {
		t.Fatalf("bridge greeting probe failed: %v", err)
	}
	// A non-SOCKS5 listener fails the greeting (EOF reading the
	// method reply).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if _, err := dialProbe(ctx, Target{Addr: ln.Addr().String(), Socks5: true, Kind: ProbeKindBridge}); err == nil {
		t.Fatal("greeting against a non-SOCKS5 listener must fail")
	}
}

func TestMonitorAlertAfterThreeAndCooldown(t *testing.T) {
	m := New()
	now := time.Now()
	m.now = func() time.Time { return now }
	var alerts []string
	m.Notify = func(text string) { alerts = append(alerts, text) }
	m.Targets = func() []Target {
		return []Target{{Name: "node1", Addr: "127.0.0.1:1", Kind: ProbeKindNode}}
	}
	// Three consecutive failures: the alert fires once, on the
	// third (default threshold 3 ≈ 3 minutes).
	for i := 0; i < 2; i++ {
		m.probeOnce(context.Background())
		if len(alerts) != 0 {
			t.Fatalf("alert fired early at failure %d: %v", i+1, alerts)
		}
		now = now.Add(ProbeInterval)
	}
	m.probeOnce(context.Background())
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert after 3 failures, got %d", len(alerts))
	}
	// A fourth failure inside the 30-minute cooldown: no repeat.
	now = now.Add(ProbeInterval)
	m.probeOnce(context.Background())
	if len(alerts) != 1 {
		t.Fatalf("alert repeated inside cooldown: %v", alerts)
	}
	// Recovery after the cooldown: a success sends the recovery
	// notice, and the alert state resets.
	now = now.Add(31 * time.Minute)
	m.dial = func(_ context.Context, _ Target) (time.Duration, error) { return time.Millisecond, nil }
	m.probeOnce(context.Background())
	if len(alerts) != 2 || !strings.Contains(alerts[1], "已恢复") {
		t.Fatalf("expected recovery notice, got %v", alerts)
	}
}

func TestMonitorSnapshotAndPersist(t *testing.T) {
	m := New()
	m.PersistPath = filepath.Join(t.TempDir(), "health.json")
	m.ProbeTarget = DefaultProbeRemote
	m.recordProbe("node1", true, 1200, ProbeKindEndToEnd)
	m.recordProbe("node1", false, 0, ProbeKindEndToEnd)
	m.RecordForward("DIRECT", true, 500)
	m.AddEgressTraffic("node1", 100, 200)
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	h, err := LoadSnapshotFile(m.PersistPath)
	if err != nil {
		t.Fatalf("LoadSnapshotFile: %v", err)
	}
	if len(h.Egress) != 2 {
		t.Fatalf("expected 2 egress rows, got %+v", h.Egress)
	}
	var node1 *EgressHealth
	for i := range h.Egress {
		if h.Egress[i].Name == "node1" {
			node1 = &h.Egress[i]
		}
	}
	if node1 == nil {
		t.Fatalf("node1 missing: %+v", h.Egress)
	}
	if node1.Probe1h.Count != 2 || node1.Probe1h.Fail != 1 {
		t.Fatalf("node1 window = %+v, want count 2 fail 1", node1.Probe1h)
	}
	if node1.UpBytes != 100 || node1.DownBytes != 200 {
		t.Fatalf("node1 traffic = %d/%d, want 100/200", node1.UpBytes, node1.DownBytes)
	}
	if node1.Kind != ProbeKindEndToEnd {
		t.Fatalf("node1 kind = %v, want EndToEnd", node1.Kind)
	}
	// A missing file is an error (the Bot turns it into "no data
	// yet"), not a panic.
	if _, err := LoadSnapshotFile(filepath.Join(t.TempDir(), "nope.json")); err == nil {
		t.Fatal("missing snapshot must be an error")
	}
}

func TestFormatUS(t *testing.T) {
	if got := FormatUS(0); got != "0ms" {
		t.Errorf("FormatUS(0) = %q", got)
	}
	if got := FormatUS(50); got != "≤0.1ms" {
		t.Errorf("FormatUS(50) = %q", got)
	}
	if got := FormatUS(1500); got != "1.5ms" {
		t.Errorf("FormatUS(1500) = %q", got)
	}
	if strings.Contains(FormatUS(50), "<") {
		t.Error("FormatUS must never emit a bare '<' (Telegram HTML)")
	}
}
