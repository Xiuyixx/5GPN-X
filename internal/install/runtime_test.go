package install

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/cert"
	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/dns"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/ingress"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/policy"
	"github.com/Xiuyixx/5GPN-X/internal/quic"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/service"

	mdns "github.com/miekg/dns"
)

// testResponseWriter captures what the pipeline writes, with a
// private client address (the pipeline keys its private/public
// decision off the remote address).
type testResponseWriter struct {
	remote net.Addr
	msgs   []*mdns.Msg
}

func (w *testResponseWriter) LocalAddr() net.Addr  { return &net.TCPAddr{IP: net.ParseIP("127.0.0.1")} }
func (w *testResponseWriter) RemoteAddr() net.Addr { return w.remote }
func (w *testResponseWriter) WriteMsg(m *mdns.Msg) error {
	w.msgs = append(w.msgs, m)
	return nil
}
func (w *testResponseWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *testResponseWriter) Close() error                { return nil }
func (w *testResponseWriter) TsigStatus() error           { return nil }
func (w *testResponseWriter) TsigTimersOnly(bool)         {}
func (w *testResponseWriter) Hijack()                     {}

func testManager(t *testing.T) *manage.Manager {
	t.Helper()
	dir := t.TempDir()
	m, err := manage.Open(manage.Paths{
		Config:   filepath.Join(dir, "conf", "5gpn-go.json"),
		ExitsDir: filepath.Join(dir, "exits"),
		Legacy: migrate.Paths{
			ConfDir:      filepath.Join(dir, "conf"),
			ExitsDir:     filepath.Join(dir, "exits"),
			Rules:        filepath.Join(dir, "rules.conf"),
			WireGuardDir: filepath.Join(dir, "wg"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// selfSignedCert writes a temp cert/key pair for the DoT server.
func selfSignedCert(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "dns.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"dns.example.com"},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	keyDER := x509.MarshalPKCS1PrivateKey(key)
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestRuntimeSharesOneHintStore(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := selfSignedCert(t, dir)
	rt, err := NewRuntime(RuntimeConfig{
		Gateway: ingress.GatewayConfig{HTTPListen: "127.0.0.1:0"},
		DNS: dns.Config{
			DoTListen: "127.0.0.1:0",
			DNSListen: "127.0.0.1:0",
			Upstream:  []string{"1.1.1.1:53"},
			GatewayIP: "203.0.113.10",
			CertFile:  certFile,
			KeyFile:   keyFile,
		},
		Domain: "dns.example.com",
	})
	if err != nil {
		t.Fatalf("NewRuntime = %v", err)
	}
	if rt.Gateway() == nil || rt.DNS() == nil {
		t.Fatal("gateway and DNS should both be built")
	}
	if rt.QUICServer() != nil {
		t.Error("QUIC should be skipped when its listen address is empty")
	}
	// One store, three consumers: the Gateway holds the same
	// pointer the runtime hands out...
	if rt.Gateway().Hints() != rt.Hints() {
		t.Error("Gateway hints are not the runtime's shared store")
	}
	// ...and the DNS server's OnRewrite feeds that same store.
	client := net.ParseIP("172.22.1.5")
	rt.DNS().OnRewrite(client, "example.com")
	got, ok := rt.Hints().Lookup(client)
	if !ok || got != "example.com" {
		t.Errorf("DNS OnRewrite did not land in the shared store: %q, %v", got, ok)
	}
	// End to end through the real pipeline: a private-client A
	// query for an unlisted domain is synthesised to the gateway
	// IP, and the pipeline's OnRewrite records the hint in the
	// same store the Gateway reads.
	// P1: the pipeline synthesises only through a wired engine
	// (no engine = resolve remote, never synthesise).
	eng := policy.New(config.Default())
	p, err := dns.NewPipeline(dns.Config{GatewayIP: "203.0.113.10", Engine: eng}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.OnRewrite = rt.Hints().Add
	req := new(mdns.Msg)
	req.SetQuestion("other.example.", mdns.TypeA)
	w := &testResponseWriter{remote: &net.TCPAddr{IP: client}}
	p.ServeDNS(w, req)
	if len(w.msgs) != 1 {
		t.Fatalf("pipeline wrote %d messages", len(w.msgs))
	}
	if len(w.msgs[0].Answer) != 1 {
		t.Fatalf("pipeline answer = %v", w.msgs[0].Answer)
	}
	got, ok = rt.Gateway().Hints().Lookup(client)
	if !ok || got != "other.example" {
		t.Errorf("pipeline rewrite hint via Gateway store = %q, %v", got, ok)
	}
}

func TestRuntimeGatewayAllowsPublicSources(t *testing.T) {
	// 2026-11-28 phone outage: the phone reaches the gateway from
	// a public IP (no carrier intranet link, no 172.22 identity),
	// but the runtime wired the Gateway's ClientCIDRs to
	// 172.22.0.0/16, so every phone connection died in the
	// application-layer client check (ClientDenied) even if the
	// firewall let it through. A connection from 127.0.0.1 — also
	// not a 172.22 address — must pass the client check and reach
	// sniffing (NoHost on empty input), not ClientDenied.
	dir := t.TempDir()
	certFile, keyFile := selfSignedCert(t, dir)
	rt, err := NewRuntime(RuntimeConfig{
		Gateway: ingress.GatewayConfig{HTTPListen: "127.0.0.1:0", PeekTimeout: 50 * time.Millisecond},
		DNS: dns.Config{
			DoTListen: "127.0.0.1:0",
			DNSListen: "127.0.0.1:0",
			Upstream:  []string{"1.1.1.1:53"},
			GatewayIP: "203.0.113.10",
			CertFile:  certFile,
			KeyFile:   keyFile,
		},
		Domain: "dns.example.com",
	})
	if err != nil {
		t.Fatalf("NewRuntime = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- rt.Serve(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for rt.Gateway().HTTPAddr() == "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if rt.Gateway().HTTPAddr() == "" {
		t.Fatal("gateway did not bind")
	}
	conn, err := net.Dial("tcp", rt.Gateway().HTTPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		snap := rt.Gateway().Snapshot()
		if snap.ClientDenied > 0 {
			t.Fatalf("public-source connection was ClientDenied (want it to pass the client check): %+v", snap)
		}
		if snap.NoHost > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("connection was neither denied nor sniff-failed within 5s: %+v", rt.Gateway().Snapshot())
}

func TestRuntimeQUICAllowsPublicSources(t *testing.T) {
	// Same outage at the QUIC layer: the runtime left the QUIC
	// server's ClientCIDRs at its 172.22.0.0/16 default, so a
	// phone's UDP 443 datagrams were dropped (clientRejected)
	// before any SNI handling. A datagram from 127.0.0.1 must not
	// be client-rejected.
	dir := t.TempDir()
	certFile, keyFile := selfSignedCert(t, dir)
	rt, err := NewRuntime(RuntimeConfig{
		Gateway: ingress.GatewayConfig{HTTPListen: "127.0.0.1:0"},
		QUIC:    quic.Config{Listen: "127.0.0.1:0"},
		DNS: dns.Config{
			DoTListen: "127.0.0.1:0",
			DNSListen: "127.0.0.1:0",
			Upstream:  []string{"1.1.1.1:53"},
			GatewayIP: "203.0.113.10",
			CertFile:  certFile,
			KeyFile:   keyFile,
		},
		Domain: "dns.example.com",
	})
	if err != nil {
		t.Fatalf("NewRuntime = %v", err)
	}
	if rt.QUICServer() == nil {
		t.Fatal("QUIC server should be built when its listen address is set")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- rt.Serve(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	var qaddr string
	for time.Now().Before(deadline) {
		if qaddr = rt.QUICServer().Addr(); qaddr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if qaddr == "" {
		t.Fatal("QUIC server did not bind")
	}
	uc, err := net.Dial("udp", qaddr)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	if _, err := uc.Write([]byte{0x00, 0x00, 0x00, 0x01}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	start := time.Now()
	for time.Now().Before(deadline) {
		if got := rt.QUICServer().Stats().ClientRejected; got > 0 {
			t.Fatalf("public-source QUIC datagram was client-rejected (want 0), stats: %+v", rt.QUICServer().Stats())
		}
		// The read loop wakes at least once a second, so a
		// datagram not rejected within 1.5s was accepted past
		// the client check.
		if time.Since(start) > 1500*time.Millisecond {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("QUIC datagram was not processed within 3s")
}

func TestRuntimeChallengeStoreSharedWithGateway(t *testing.T) {
	cm := cert.New(cert.Config{Domain: "dns.example.com"})
	rt, err := NewRuntime(RuntimeConfig{
		Gateway: ingress.GatewayConfig{HTTPListen: "127.0.0.1:0"},
		Cert:    cm,
	})
	if err != nil {
		t.Fatalf("NewRuntime = %v", err)
	}
	// Registering through cert lands in the same store the Gateway
	// serves http-01 challenges from.
	if err := cm.RegisterChallenge("test-token_1", "test-token_1.keyauth"); err != nil {
		t.Fatalf("RegisterChallenge = %v", err)
	}
	got, ok := rt.Challenges().Get("test-token_1")
	if !ok || got != "test-token_1.keyauth" {
		t.Errorf("challenge not visible to the Gateway: %q, %v", got, ok)
	}
	// And the runtime's store is the one cert was given.
	if cm.ChallengeStore == nil {
		t.Error("cert manager should have a challenge store after assembly")
	}
}

func TestRuntimeDefaultExitSwitch(t *testing.T) {
	// M12 wiring check: switching the default exit goes through
	// the mihomo engine, and the switch must succeed without
	// any router bridge.
	ctx := context.Background()
	mgr := testManager(t)
	if _, err := NewRuntime(RuntimeConfig{
		Manager: mgr,
		Gateway: ingress.GatewayConfig{HTTPListen: "127.0.0.1:0"},
		Mihomo:  testMihomoConfig(t),
	}); err != nil {
		t.Fatalf("NewRuntime = %v", err)
	}
	if _, _, err := mgr.ApplyCurrentExit(ctx, "local"); err != nil {
		t.Fatalf("ApplyCurrentExit(local) with the mihomo engine = %v", err)
	}
	if got, _ := mgr.ExitStore().CurrentExit(); got != "local" {
		t.Errorf("current exit = %q, want local", got)
	}
	if got := mgr.Snapshot().DefaultExit; got != "local" {
		t.Errorf("DefaultExit = %q, want local", got)
	}
	// "smart" is not an exit: the removed mode is refused.
	if _, _, err := mgr.ApplyCurrentExit(ctx, "smart"); err == nil {
		t.Fatal("ApplyCurrentExit(smart) accepted the removed mode")
	}
	if got, _ := mgr.ExitStore().CurrentExit(); got != "local" {
		t.Errorf("current exit after rejected smart switch = %q, want local", got)
	}
}

func TestRuntimeLoadsCompiledRuleTable(t *testing.T) {
	// D21: NewRuntime loads the compiled rule table into the
	// manager's live decider at startup, so the Gateway/QUIC
	// decider (policy.NewChain via Manager.Decision) sees
	// set-backed rules instead of the bare cfg.Rules parse.
	mgr := testManager(t)
	paths := mgr.ExitStore().Paths()
	rulesFile := paths.RulesFile
	if err := os.MkdirAll(filepath.Dir(rulesFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulesFile, []byte("DOMAIN-SUFFIX,example.com,direct\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	defaultsFile := filepath.Join(filepath.Dir(rulesFile), "rules-default.conf")
	if err := os.WriteFile(defaultsFile, []byte("# no built-in defaults in this test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	currentExit := filepath.Join(paths.ConfDir, "current-exit")
	if err := os.MkdirAll(filepath.Dir(currentExit), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(currentExit, []byte("smart\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := &rules.Store{
		RulesPath:    rulesFile,
		DefaultPath:  defaultsFile,
		LockFile:     filepath.Join(t.TempDir(), "routing.lock"),
		RulesetCache: filepath.Join(t.TempDir(), "rulesets"),
		CurrentExit:  currentExit,
	}
	mgr.SetRulesStore(store)
	// No table yet: the rule text is in cfg.Rules, but the
	// decision falls through to FINAL.
	if d := mgr.Decision("", "example.com"); d.Rule != "FINAL" {
		t.Fatalf("before NewRuntime: Decision(example.com) = %+v, want FINAL", d)
	}
	if _, err := NewRuntime(RuntimeConfig{
		Manager: mgr,
		Gateway: ingress.GatewayConfig{HTTPListen: "127.0.0.1:0"},
		Mihomo:  testMihomoConfig(t),
	}); err != nil {
		t.Fatalf("NewRuntime = %v", err)
	}
	if d := mgr.Decision("", "example.com"); d.Action != "DIRECT" || d.Rule != "DOMAIN-SUFFIX,example.com,direct" {
		t.Fatalf("after NewRuntime: Decision(example.com) = %+v, want DIRECT via the rule", d)
	}
}

func TestRuntimeLegacyStopper(t *testing.T) {
	ctx := context.Background()
	mgr := testManager(t)
	paths := mgr.ExitStore().Paths()
	// One legacy mihomo exit: a *.json (the migration trigger)
	// plus its .type file, and current-exit pointing at it.
	for _, dir := range []string{paths.ExitsDir, paths.WireGuardDir, paths.ConfDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(paths.ExitsDir, "legacy1.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.ExitsDir, "legacy1.type"), []byte("shadowsocks\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.ConfDir, "current-exit"), []byte("legacy1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// A systemd dir for the service manager (the glob stop needs
	// no unit files to exist — systemd expands the pattern).
	systemdDir := filepath.Join(t.TempDir(), "systemd")
	if err := os.MkdirAll(systemdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ctl := &fakeSystemctl{systemdDir: systemdDir, active: map[string]bool{}}
	svcCfg := service.Config{SystemdDir: systemdDir}.WithDefaults()
	svc := service.NewManager(svcCfg, ctl)

	if _, err := NewRuntime(RuntimeConfig{
		Manager:  mgr,
		Services: svc,
		Gateway:  ingress.GatewayConfig{HTTPListen: "127.0.0.1:0"},
		Mihomo:   testMihomoConfig(t),
	}); err != nil {
		t.Fatalf("NewRuntime = %v", err)
	}
	migration, err := mgr.MigrateSingBoxLegacy(ctx)
	if err != nil {
		t.Fatalf("MigrateSingBoxLegacy = %v", err)
	}
	if len(migration.Moved) != 1 || migration.Moved[0] != "legacy1" {
		t.Fatalf("moved = %v, want [legacy1]", migration.Moved)
	}
	if !migration.CurrentReset {
		t.Error("current exit should have been reset to local")
	}
	// The stopper stops the legacy units with the same glob
	// exits.sh used — one systemctl stop for the pattern, not
	// one per exit (the legacy files are already moved by the
	// time the stopper runs, so per-exit stops would find
	// nothing).
	if !ctl.saw("stop", "5gpn-singbox@*.service") {
		t.Errorf("legacy stopper did not stop the mihomo glob (calls: %v)", ctl.calls)
	}
}

func TestRuntimeWithoutServicesLeavesLegacyUnitsAlone(t *testing.T) {
	ctx := context.Background()
	mgr := testManager(t)
	paths := mgr.ExitStore().Paths()
	for _, dir := range []string{paths.ExitsDir, paths.ConfDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(paths.ExitsDir, "legacy1.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRuntime(RuntimeConfig{
		Manager: mgr,
		Gateway: ingress.GatewayConfig{HTTPListen: "127.0.0.1:0"},
		Mihomo:  testMihomoConfig(t),
	}); err != nil {
		t.Fatalf("NewRuntime = %v", err)
	}
	// No Services wired: the migration still moves the files, it
	// just has no stopper to call.
	migration, err := mgr.MigrateSingBoxLegacy(ctx)
	if err != nil {
		t.Fatalf("MigrateSingBoxLegacy = %v", err)
	}
	if len(migration.Moved) != 1 {
		t.Fatalf("moved = %v, want [legacy1]", migration.Moved)
	}
}

func TestRuntimeRegistersMihomoEngine(t *testing.T) {
	ctx := context.Background()
	mgr := testManager(t)
	if _, err := mgr.AddExitURI("tokyo", testSSURI); err != nil {
		t.Fatal(err)
	}
	// The engine's bridge manager uses the stub binary; the
	// default registration validation will fail (the stub listens
	// on no SOCKS port), but the failure must come from the engine
	// itself — not ErrEngineNotWired, which is what an unwired
	// store returns.
	rt, err := NewRuntime(RuntimeConfig{
		Manager: mgr,
		Gateway: ingress.GatewayConfig{HTTPListen: "127.0.0.1:0"},
		Mihomo:  testMihomoConfig(t),
	})
	if err != nil {
		t.Fatalf("NewRuntime = %v", err)
	}
	if rt.Engine() == nil {
		t.Fatal("engine should be built")
	}
	err = mgr.ExitUp(ctx, "tokyo")
	if err == nil {
		t.Fatal("ExitUp against the stub should fail validation, not succeed")
	}
	if errors.Is(err, egress.ErrEngineNotWired) {
		t.Errorf("ExitUp = %v: engine was not registered on the manager", err)
	}
	// DIRECT is registered in the fresh registry.
	if _, ok := rt.Registry().Get(egress.Direct); !ok {
		t.Error("DIRECT dialer should be registered")
	}
}

func testMihomoConfig(t *testing.T) process.Config {
	t.Helper()
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return process.Config{
		BinaryPath:  writeStub(t, binDir),
		ConfigDir:   filepath.Join(dir, "mihomo"),
		LogDir:      filepath.Join(dir, "log"),
		StopTimeout: 2 * time.Second,
		GracePeriod: 100 * time.Millisecond,
	}
}

func TestRuntimeServeCancelsPromptly(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{
		Gateway: ingress.GatewayConfig{HTTPListen: "127.0.0.1:0"},
	})
	if err != nil {
		t.Fatalf("NewRuntime = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rt.Serve(ctx) }()
	// Let the Gateway bind, then cancel.
	deadline := time.Now().Add(2 * time.Second)
	for rt.Gateway().HTTPAddr() == "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if rt.Gateway().HTTPAddr() == "" {
		t.Fatal("gateway did not bind")
	}
	cancel()
	select {
	case err := <-done:
		// F7-02/S1: a clean context shutdown is not an error —
		// Serve returns nil (the old first-error-cancels-all
		// contract returned context.Canceled here).
		if err != nil {
			t.Errorf("Serve after cancel = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("Serve did not return after context cancel")
	}
}

func TestRuntimeGatewayLogfWired(t *testing.T) {
	// N2: the runtime must never leave the gateway Logf nil — a
	// nil Logf discarded the unknown-egress line while traffic
	// silently fell back to DIRECT. NewRuntime defaults the
	// logger to log.Printf; a caller-supplied Logf is kept (its
	// use by the gateway is proven end to end by
	// TestRuntimeServeAppliesCurrentExit).
	rt, err := NewRuntime(RuntimeConfig{
		Gateway: ingress.GatewayConfig{HTTPListen: "127.0.0.1:0"},
	})
	if err != nil {
		t.Fatalf("NewRuntime = %v", err)
	}
	if rt.Logf() == nil {
		t.Fatal("runtime Logf should default to a logger, never nil")
	}
}

func TestRuntimeServeAppliesCurrentExit(t *testing.T) {
	// N2: the daemon must bring the default exit's bridge up in
	// its own process at startup, so the gateway registry has a
	// dialer for it. Before this fix Serve never applied the
	// default exit and every named-exit connection fell back to
	// DIRECT (silently, because Logf was nil too).
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr := testManager(t)
	if _, err := mgr.AddExitURI("tokyo", testSSURI); err != nil {
		t.Fatal(err)
	}
	// Switch the default exit through the manager (not by writing
	// the file): cfg.Final must follow the default exit, or the
	// gateway's FINAL would stay DIRECT and never fail-closed on
	// the missing tokyo dialer.
	if _, _, err := mgr.ApplyCurrentExit(ctx, "tokyo"); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var logs []string
	logf := func(format string, args ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(format, args...))
		mu.Unlock()
	}
	_, loopback, err := net.ParseCIDR("127.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	rt, err := NewRuntime(RuntimeConfig{
		Manager: mgr,
		Gateway: ingress.GatewayConfig{
			HTTPListen:  "127.0.0.1:0",
			ClientCIDRs: []*net.IPNet{loopback},
		},
		Mihomo:          testMihomoConfig(t),
		BridgeValidator: func(context.Context, *process.Instance) error { return nil },
		Logf:            logf,
	})
	if err != nil {
		t.Fatalf("NewRuntime = %v", err)
	}
	t.Cleanup(func() {
		for _, inst := range rt.Engine().Manager().List() {
			_ = inst.Stop()
		}
	})
	// ApplyCurrentExit on its own: the dialer is registered in
	// this process and the bridge address is known.
	if err := rt.ApplyCurrentExit(ctx); err != nil {
		t.Fatalf("ApplyCurrentExit = %v", err)
	}
	// 1.2.11: startup publishes the live exit, so the Bot can
	// verify a switch against the gateway's actual exit even
	// before the first SIGHUP reload.
	if live, err := mgr.ExitStore().LiveExit(); err != nil || live != "tokyo" {
		t.Fatalf("live exit after Runtime.ApplyCurrentExit = %q, %v, want tokyo", live, err)
	}
	addr, ok := rt.Engine().SocksAddr("tokyo")
	if !ok || addr == "" {
		t.Fatalf("SocksAddr(tokyo) = %q, %v after ApplyCurrentExit", addr, ok)
	}
	if _, ok := rt.Registry().Get("tokyo"); !ok {
		t.Fatal("tokyo dialer should be registered after ApplyCurrentExit")
	}
	// Serve applies it again (idempotent) before binding, and
	// the gateway Logf is live: drop the dialer from the
	// registry and the gateway must log the unknown-egress
	// fail-closed drop instead of dialing direct.
	done := make(chan error, 1)
	go func() { done <- rt.Serve(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for rt.Gateway().HTTPAddr() == "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if rt.Gateway().HTTPAddr() == "" {
		t.Fatal("gateway did not bind")
	}
	rt.Registry().Remove("tokyo")
	conn, err := net.Dial("tcp", rt.Gateway().HTTPAddr())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		conn.Close()
		t.Fatal("expected close for an unknown egress (fail-closed)")
	}
	conn.Close()
	cancel()
	select {
	case err := <-done:
		// F7-02/S1: clean context shutdown returns nil (see
		// TestRuntimeServeCancelsPromptly).
		if err != nil {
			t.Errorf("Serve after cancel = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("Serve did not return after context cancel")
	}
	mu.Lock()
	joined := strings.Join(logs, "\n")
	mu.Unlock()
	if !strings.Contains(joined, `current exit "tokyo" bridge up`) {
		t.Errorf("logs=%q, want the startup bridge-up line", joined)
	}
	if !strings.Contains(joined, `unknown egress "tokyo"`) || !strings.Contains(joined, "fail-closed") {
		t.Errorf("logs=%q, want the gateway unknown-egress fail-closed line via the wired Logf", joined)
	}
}

func TestRuntimeQUICBuiltWhenConfigured(t *testing.T) {
	dir := t.TempDir()
	dnsFile := filepath.Join(dir, "remote-dns")
	if err := os.WriteFile(dnsFile, []byte("1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rt, err := NewRuntime(RuntimeConfig{
		Gateway: ingress.GatewayConfig{HTTPListen: "127.0.0.1:0"},
		QUIC: quic.Config{
			Listen:  "127.0.0.1:0",
			DNSFile: dnsFile,
		},
	})
	if err != nil {
		t.Fatalf("NewRuntime = %v", err)
	}
	if rt.QUICServer() == nil {
		t.Error("QUIC server should be built when Listen is set")
	}
	// The in-process server uses ValidateServer, which does not
	// require a DNS file (the server dials by domain through the
	// egress layer and never does its own backend DNS lookup), so
	// a QUIC config without one still assembles.
	if _, err := NewRuntime(RuntimeConfig{
		Gateway: ingress.GatewayConfig{HTTPListen: "127.0.0.1:0"},
		QUIC:    quic.Config{Listen: "127.0.0.1:0"},
	}); err != nil {
		t.Errorf("QUIC without a DNS file should still assemble (in-process server): %v", err)
	}
}

// TestRuntimeServeStartupBindFailure (F7-02/S1): a component that
// fails to bind at startup still fails Serve promptly (systemd
// restarts us) — only a component that ran and then exited is
// isolated from the others.
func TestRuntimeServeStartupBindFailure(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	rt, err := NewRuntime(RuntimeConfig{
		Gateway: ingress.GatewayConfig{HTTPListen: occupied.Addr().String()},
	})
	if err != nil {
		t.Fatalf("NewRuntime = %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- rt.Serve(ctx) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Serve with an occupied gateway port returned nil, want a bind error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return promptly on startup bind failure")
	}
}

func TestRuntimePreferenceReloadAndSave(t *testing.T) {
	m := testManager(t)
	if _, err := m.AddExitURI("tokyo", testSSURI); err != nil {
		t.Fatal(err)
	}
	if err := m.SetExit(context.Background(), "tokyo"); err != nil {
		t.Fatal(err)
	}
	rt, err := NewRuntime(RuntimeConfig{
		Manager: m, Mihomo: testMihomoConfig(t),
		QUIC:            quic.Config{Listen: "127.0.0.1:0"},
		BridgeValidator: func(context.Context, *process.Instance) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	e := rt.Engine()
	defer e.Manager().Stop("tokyo")
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	e.probeIPv6 = func(string, time.Duration) bool {
		started <- struct{}{}
		<-release
		return true
	}
	if err := rt.ApplyCurrentExit(context.Background()); err != nil {
		t.Fatal(err)
	}
	check := func(prefer, socksV6 bool) {
		t.Helper()
		localV6 := !prefer && egress.ProbeLocalIPv6()
		if e.ipv4Preferred() != prefer || m.Snapshot().IPv4Preferred() != prefer || m.Engine().EgressHasV6() != localV6 {
			t.Fatalf("policy/engine mismatch, prefer_ipv4=%v", prefer)
		}
		for name, want := range map[string]bool{egress.Direct: localV6, "tokyo": socksV6} {
			tcp, ok := rt.Registry().Get(name)
			udp, udpOK := e.udpDialer(name)
			if !ok || !udpOK || tcp.(interface{ HasIPv6() bool }).HasIPv6() != want || udp.(interface{ HasIPv6() bool }).HasIPv6() != want {
				t.Fatalf("%s TCP/UDP want IPv6=%v", name, want)
			}
		}
	}
	bounded := func(fn func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- fn() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("runtime reload/save blocked on manager lock or probe")
		}
	}
	write := func(prefer bool) {
		t.Helper()
		c := m.Snapshot()
		c.PreferIPv4 = &prefer
		if err := c.Save(filepath.Join(m.ExitStore().Paths().ConfDir, "5gpn-go.json")); err != nil {
			t.Fatal(err)
		}
	}
	check(true, false)
	write(false)
	bounded(m.Reload)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("no SOCKS5 probe on opt-out")
	}
	check(false, false)
	bounded(m.ReloadRuntime)
	unblock()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		d, _ := rt.Registry().Get("tokyo")
		if d.(*egress.SOCKS5Dialer).HasIPv6() {
			break
		}
		time.Sleep(time.Millisecond)
	}
	check(false, true)
	old, _ := rt.Registry().Get("tokyo")
	write(true)
	bounded(m.ReloadRuntime)
	check(true, false)
	if !old.(*egress.SOCKS5Dialer).HasIPv6() {
		t.Fatal("modified a published dialer")
	}
	rt.Registry().Remove(egress.Direct)
	bounded(func() error { return m.SetExit(context.Background(), egress.Local) })
	if m.Snapshot().DefaultExit != egress.Local {
		t.Fatal("save did not switch exit")
	}
	check(true, false)
	if len(started) != 0 {
		t.Fatal("redundant IPv6 probe")
	}
}

func TestRuntimePreferenceConcurrentReload(t *testing.T) {
	m := testManager(t)
	rt, err := NewRuntime(RuntimeConfig{Manager: m, Mihomo: testMihomoConfig(t), QUIC: quic.Config{Listen: "127.0.0.1:0"}})
	if err != nil {
		t.Fatal(err)
	}
	e := rt.Engine()
	e.probeIPv6 = func(string, time.Duration) bool { return true }
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			e.OnSocksAddrChanged("bridge", "127.0.0.1:12345")
			e.ipv4Preferred()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			m.Engine().EgressHasV6()
			for _, name := range []string{egress.Direct, "bridge"} {
				if tcp, ok := rt.Registry().Get(name); ok {
					tcp.(interface{ HasIPv6() bool }).HasIPv6()
				}
				if udp, ok := e.udpDialer(name); ok {
					udp.(interface{ HasIPv6() bool }).HasIPv6()
				}
			}
		}
	}()
	for i := 0; i < 30; i++ {
		c := m.Snapshot()
		prefer := i%2 != 0
		c.PreferIPv4 = &prefer
		if err := c.Save(filepath.Join(m.ExitStore().Paths().ConfDir, "5gpn-go.json")); err != nil {
			t.Fatal(err)
		}
		if err := m.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	if !e.ipv4Preferred() || m.Engine().EgressHasV6() {
		t.Fatal("stale preference after concurrent reload")
	}
}
