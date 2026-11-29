package process

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
)

// withLocalValidateTargets points the probe at a local plain-HTTP
// server on host:port and restores the defaults afterwards.
func withLocalValidateTargets(t *testing.T, addr string) {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	orig := ValidateTargets
	ValidateTargets = []ValidateTarget{{Host: host, Port: port, Path: "/generate_204"}}
	t.Cleanup(func() { ValidateTargets = orig })
}

// withLocalIPv6Targets points the IPv6 probe at a local TLS server
// on [::1]:port and restores the defaults afterwards.
func withLocalIPv6Targets(t *testing.T, addr string) {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	orig := IPv6ProbeTargets
	IPv6ProbeTargets = []IPv6ProbeTarget{{Addr: "::1", Port: port, SNI: "localhost"}}
	t.Cleanup(func() { IPv6ProbeTargets = orig })
}

// instanceWithSOCKS starts a stub instance whose SocksPort is the
// fake SOCKS server's port. The stub itself never listens on SOCKS;
// the fake server stands in for the sing-box socks inbound.
func instanceWithSOCKS(t *testing.T, dir string, socks *fakeSOCKS) *Instance {
	t.Helper()
	_, portStr, err := net.SplitHostPort(socks.Addr())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return testInstance(t, dir, func(c *Config) { c.SocksPort = port })
}

func TestHealthUpThroughRelay(t *testing.T) {
	dir := t.TempDir()
	socks := startFakeSOCKS(t, "relay")
	httpLn := listenTCP(t, "tcp", "127.0.0.1:0")
	httpAddr := serveGenerate204(t, httpLn, nil)
	withLocalValidateTargets(t, httpAddr)
	// Health also runs the IPv6 probe after a successful
	// validate: point it at a local [::1] TLS server so the
	// test stays offline and fast.
	v6Ln := listenTCP(t, "tcp", "[::1]:0")
	cert := selfSignedCert(t)
	withLocalIPv6Targets(t, serveGenerate204(t, v6Ln, &cert))

	inst := instanceWithSOCKS(t, dir, socks)
	startTestInstance(t, inst)
	hs := inst.Health(context.Background())
	if hs.State != egress.ProbeUP {
		t.Fatalf("health = %s (%s), want UP", hs.State, hs.Detail)
	}
	if hs.Latency <= 0 {
		t.Fatalf("health latency should be recorded")
	}
	if !hs.HasIPv6 {
		t.Fatalf("health should report IPv6 capability via the local [::1] probe")
	}
	// The target must reach the SOCKS server as dialled (the
	// local target uses an ephemeral port, not 80): the
	// instance resolves / dials it remotely, the prober does
	// not resolve locally first.
	targets := socks.Targets()
	found := false
	for _, tgt := range targets {
		if tgt == httpAddr {
			found = true
		}
	}
	if !found {
		t.Fatalf("SOCKS should have received a CONNECT to %s, got %v", httpAddr, targets)
	}
}

func TestHealthDownWhenSOCKSRefuses(t *testing.T) {
	dir := t.TempDir()
	socks := startFakeSOCKS(t, "refuse")
	httpLn := listenTCP(t, "tcp", "127.0.0.1:0")
	withLocalValidateTargets(t, serveGenerate204(t, httpLn, nil))

	inst := instanceWithSOCKS(t, dir, socks)
	startTestInstance(t, inst)
	hs := inst.Health(context.Background())
	if hs.State != egress.ProbeDOWN {
		t.Fatalf("health = %s, want DOWN when SOCKS refuses", hs.State)
	}
}

func TestHealthDownWhenSOCKSAcceptsButUpstreamDead(t *testing.T) {
	// The false-positive case: the SOCKS server replies CONNECT
	// success and then never relays anything. A SOCKS-only check
	// would report UP; the end-to-end GET must report DOWN (via
	// timeout) because no HTTP response ever arrives.
	dir := t.TempDir()
	socks := startFakeSOCKS(t, "hang")
	httpLn := listenTCP(t, "tcp", "127.0.0.1:0")
	withLocalValidateTargets(t, serveGenerate204(t, httpLn, nil))

	inst := instanceWithSOCKS(t, dir, socks)
	startTestInstance(t, inst)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	hs := inst.Health(ctx)
	if hs.State == egress.ProbeUP {
		t.Fatalf("health = UP on a hung upstream: SOCKS accept must not count as healthy")
	}
	if hs.State != egress.ProbeDOWN && hs.State != egress.ProbeTimeout {
		t.Fatalf("health = %s, want DOWN or TIMEOUT", hs.State)
	}
}

func TestHealthDownWhenInstanceNotRunning(t *testing.T) {
	dir := t.TempDir()
	socks := startFakeSOCKS(t, "relay")
	inst := instanceWithSOCKS(t, dir, socks)
	hs := inst.Health(context.Background())
	if hs.State != egress.ProbeDOWN {
		t.Fatalf("health of a stopped instance = %s, want DOWN", hs.State)
	}
}

func TestHealthUnknownWithoutSocksPort(t *testing.T) {
	dir := t.TempDir()
	inst := testInstance(t, dir, func(c *Config) { c.SocksPort = 0 })
	startTestInstance(t, inst)
	hs := inst.Health(context.Background())
	if hs.State != egress.ProbeUnknown {
		t.Fatalf("health without a SOCKS port = %s, want UNKNOWN", hs.State)
	}
}

func TestValidateRetriesUntilSuccess(t *testing.T) {
	// The registration gate retries: the target appears only
	// after the first probe round has already failed.
	dir := t.TempDir()
	socks := startFakeSOCKS(t, "relay")
	inst := instanceWithSOCKS(t, dir, socks)
	startTestInstance(t, inst)

	// Point validation at a port with nothing listening yet.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	withLocalValidateTargets(t, addr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- inst.Validate(ctx) }()

	// Bring the target up mid-validation.
	time.Sleep(1500 * time.Millisecond)
	ln2, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("re-listen on %s: %v", addr, err)
	}
	serveGenerate204(t, ln2, nil)

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Validate should succeed once the target appears: %v", err)
		}
	case <-time.After(9 * time.Second):
		t.Fatalf("Validate did not finish")
	}
}

func TestProbeIPv6WithLocalV6Server(t *testing.T) {
	ln := listenTCP(t, "tcp", "[::1]:0")
	cert := selfSignedCert(t)
	addr := serveGenerate204(t, ln, &cert)
	withLocalIPv6Targets(t, addr)

	dir := t.TempDir()
	socks := startFakeSOCKS(t, "relay")
	inst := instanceWithSOCKS(t, dir, socks)
	startTestInstance(t, inst)
	if !inst.ProbeIPv6(context.Background()) {
		t.Fatalf("IPv6 probe should pass through the relay to a local [::1] TLS server")
	}
}

func TestProbeIPv6FalseWhenSOCKSRefuses(t *testing.T) {
	dir := t.TempDir()
	socks := startFakeSOCKS(t, "refuse")
	inst := instanceWithSOCKS(t, dir, socks)
	startTestInstance(t, inst)
	if inst.ProbeIPv6(context.Background()) {
		t.Fatalf("IPv6 probe should fail when SOCKS refuses")
	}
}

func TestInstanceProberThroughInstance(t *testing.T) {
	dir := t.TempDir()
	socks := startFakeSOCKS(t, "relay")
	httpLn := listenTCP(t, "tcp", "127.0.0.1:0")
	httpAddr := serveGenerate204(t, httpLn, nil)
	host, portStr, err := net.SplitHostPort(httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	inst := instanceWithSOCKS(t, dir, socks)
	startTestInstance(t, inst)
	prober := NewInstanceProber(inst)
	// Plain-HTTP target on a non-443 port: SOCKS CONNECT is the
	// only check available, and it succeeds through the relay.
	if got := prober.Probe(context.Background(), host, port); got != egress.ProbeUP {
		t.Fatalf("prober = %s, want UP", got)
	}
	// Stopped instance: DOWN.
	if err := inst.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := prober.Probe(context.Background(), host, port); got != egress.ProbeDOWN {
		t.Fatalf("prober on stopped instance = %s, want DOWN", got)
	}
}

func TestInstanceProberTLSHandshakeOn443(t *testing.T) {
	// Port 443 forces the TLS-handshake leg: a SOCKS server
	// that accepts and then hangs must NOT report UP, even
	// though the CONNECT itself succeeded.
	dir := t.TempDir()
	socks := startFakeSOCKS(t, "hang")
	inst := instanceWithSOCKS(t, dir, socks)
	startTestInstance(t, inst)
	prober := NewInstanceProber(inst)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	got := prober.Probe(ctx, "example.com", 443)
	if got == egress.ProbeUP {
		t.Fatalf("prober on 443 with a hung upstream = UP: SOCKS accept must not count as healthy")
	}
	if got != egress.ProbeDOWN && got != egress.ProbeTimeout {
		t.Fatalf("prober = %s, want DOWN or TIMEOUT", got)
	}
}
