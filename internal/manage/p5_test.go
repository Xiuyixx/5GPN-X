package manage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/monitor"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// seedBuiltinCache writes minimal valid builtin lists into dir.
func seedBuiltinCache(t *testing.T, dir, domains, cidrs string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cn-domain.list"), []byte(domains), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip_cn.list"), []byte(cidrs), 0o644); err != nil {
		t.Fatal(err)
	}
}

// readyManager returns a test manager whose domestic rule sets are
// loaded and Ready, with exit node1 registered.
func readyManager(t *testing.T) *Manager {
	t.Helper()
	cacheDir := filepath.Join(t.TempDir(), "rulesets")
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	seedBuiltinCache(t, cacheDir, "example.cn\n", "10.0.0.0/8\n")
	m, _ := newTestManager(t)
	if _, err := m.AddExitURI("node1", testSSURI); err != nil {
		t.Fatalf("AddExitURI: %v", err)
	}
	f := ruleset.NewFetcher(cacheDir)
	m.SetBuiltinSets(ruleset.LoadBuiltinSetsCached(f).Sets)
	if !m.Engine().DomesticRulesReady() {
		t.Fatal("test setup: domestic rules must be ready")
	}
	return m
}

func TestSwitchEgressRefusesWithoutDomesticRules(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "rulesets")
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	m, _ := newTestManager(t)
	if _, err := m.AddExitURI("node1", testSSURI); err != nil {
		t.Fatalf("AddExitURI: %v", err)
	}
	// Point the builtin sources at an unreachable host so the
	// on-demand refresh fails fast (connection refused) instead
	// of hanging on the real Loyalsoldier URLs.
	m.SetBuiltinSetSources([]ruleset.BuiltinSet{
		{Name: ruleset.BuiltinCNDomainName, URL: "http://127.0.0.1:1/cn.txt", Behavior: "domain", IntervalHours: 24},
		{Name: ruleset.BuiltinGeoIPCNName, URL: "http://127.0.0.1:1/cn-ip.txt", Behavior: "ipcidr", IntervalHours: 24},
	})
	if err := m.SwitchEgress(context.Background(), "node1"); err == nil {
		t.Fatal("switch to a proxy exit with no domestic rules must be refused")
	} else if !strings.Contains(err.Error(), "domestic direct rules not ready") {
		t.Fatalf("unexpected error: %v", err)
	}
	if cur, _ := m.ExitStore().CurrentExit(); cur != "local" {
		t.Fatalf("current exit changed to %q after a refused switch", cur)
	}
}

func TestSwitchEgressWithReadyRulesAndDeadBridge(t *testing.T) {
	m := readyManager(t)
	// A bridge address that refuses connections: the verify gate
	// must refuse the switch before anything is written.
	m.SetBridgeAddrResolver(func(name string) (string, bool) {
		return "127.0.0.1:1", true
	})
	if err := m.SwitchEgress(context.Background(), "node1"); err == nil {
		t.Fatal("switch to an exit with a dead bridge must be refused")
	} else if !strings.Contains(err.Error(), "verification failed") {
		t.Fatalf("unexpected error: %v", err)
	}
	if cur, _ := m.ExitStore().CurrentExit(); cur != "local" {
		t.Fatalf("current exit changed to %q after a refused switch", cur)
	}
}

func TestSwitchEgressWithReadyRulesSucceeds(t *testing.T) {
	m := readyManager(t)
	if err := m.SwitchEgress(context.Background(), "node1"); err != nil {
		t.Fatalf("SwitchEgress: %v", err)
	}
	if cur, _ := m.ExitStore().CurrentExit(); cur != "node1" {
		t.Fatalf("current exit = %q, want node1", cur)
	}
	// Back to local needs no gates.
	if err := m.SwitchEgress(context.Background(), "local"); err != nil {
		t.Fatalf("SwitchEgress(local): %v", err)
	}
	if cur, _ := m.ExitStore().CurrentExit(); cur != "local" {
		t.Fatalf("current exit = %q, want local", cur)
	}
}

func TestSwitchEgressUnknownExit(t *testing.T) {
	m, _ := newTestManager(t)
	if err := m.SwitchEgress(context.Background(), "nope"); err == nil {
		t.Fatal("unknown exit must be refused")
	}
}

// fakeBridge is a minimal SOCKS5 server relaying to a target, for
// switch/test verification tests.
type fakeBridge struct {
	ln net.Listener
}

func newFakeBridge(t *testing.T) *fakeBridge {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeBridge{ln: ln}
	go f.serve()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *fakeBridge) addr() string { return f.ln.Addr().String() }

func (f *fakeBridge) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeBridge) handle(c net.Conn) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	if _, err := io.CopyN(io.Discard, c, int64(hdr[1])); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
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
	pb := make([]byte, 2)
	if _, err := io.ReadFull(c, pb); err != nil {
		return
	}
	target, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprint(int(pb[0])<<8|int(pb[1]))), 2*time.Second)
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

func TestSwitchEgressVerifiesLiveBridge(t *testing.T) {
	m := readyManager(t)
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer httpSrv.Close()
	// Point the verify targets at the local HTTP server so the
	// end-to-end check runs offline.
	hostport := strings.TrimPrefix(httpSrv.URL, "http://")
	_, port, _ := net.SplitHostPort(hostport)
	oldTargets := egress.VerifyTargets
	egress.VerifyTargets = []egress.VerifyTarget{{Host: "127.0.0.1", Port: port, Path: "/generate_204"}}
	defer func() { egress.VerifyTargets = oldTargets }()
	bridge := newFakeBridge(t)
	m.SetBridgeAddrResolver(func(name string) (string, bool) { return bridge.addr(), true })
	if err := m.SwitchEgress(context.Background(), "node1"); err != nil {
		t.Fatalf("SwitchEgress with a live bridge: %v", err)
	}
	if cur, _ := m.ExitStore().CurrentExit(); cur != "node1" {
		t.Fatalf("current exit = %q, want node1", cur)
	}
}

func TestTestEgressDirectAndUnknown(t *testing.T) {
	m, _ := newTestManager(t)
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
	m.SetProbeRemote(ln.Addr().String())
	if d, err := m.TestEgress(context.Background(), "DIRECT"); err != nil || d <= 0 {
		t.Fatalf("TestEgress(DIRECT) = %v, %v", d, err)
	}
	if _, err := m.TestEgress(context.Background(), "nope"); err == nil {
		t.Fatal("unknown exit must fail TestEgress")
	}
	if _, err := m.TestEgress(context.Background(), "node1"); err == nil {
		t.Fatal("exit with no bridge must fail TestEgress")
	}
}

func TestManagerProbeMissingEgress(t *testing.T) {
	cfg := config.Default()
	// The exit is declared in config (so the engine accepts the
	// rule) but its bridge was never started, so the Manager's
	// registry has no dialer for it: the probe must say so
	// explicitly at the egress layer instead of silently
	// falling back to DIRECT.
	cfg.Egress = []config.EgressConfig{{Name: "gone"}}
	cfg.Rules = []string{"DOMAIN-SUFFIX,example.com,proxy:gone"}
	m := New(cfg, "")
	tr := m.Probe(context.Background(), "example.com")
	if tr.OK() {
		t.Fatalf("probe with a missing exit must fail:\n%s", tr.String())
	}
	if !strings.Contains(tr.String(), "出口缺失，已回退 DIRECT") {
		t.Fatalf("missing exit must be explicit:\n%s", tr.String())
	}
}

// fakeDirectDialer dials through net directly, ignoring the
// PublicOnly guard — the guard is the real DIRECT dialer's job,
// not the probe's, so a probe test that needs a reachable target
// injects a dialer that can reach it.
type fakeDirectDialer struct {
	dial func(ctx context.Context, addr string) (net.Conn, error)
}

func (f fakeDirectDialer) DialContext(ctx context.Context, addr string) (net.Conn, error) {
	return f.dial(ctx, addr)
}

// TestManagerProbeDirectBareIP: a bare-IP target on a reachable
// listener passes end to end (policy → DIRECT → TCP connect;
// TLS is skipped for bare IPs).
func TestManagerProbeDirectBareIP(t *testing.T) {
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
			time.Sleep(50 * time.Millisecond)
			c.Close()
		}
	}()
	m := New(config.Default(), "")
	reg := egress.NewRegistry()
	if err := reg.Register(egress.Direct, fakeDirectDialer{dial: func(ctx context.Context, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}}); err != nil {
		t.Fatal(err)
	}
	m.SetRegistry(reg)
	tr := m.Probe(context.Background(), ln.Addr().String())
	if !tr.OK() {
		t.Fatalf("bare-IP probe should pass:\n%s", tr.String())
	}
}

// TestManagerProbeLoopbackGuarded: a bare-IP target on loopback is
// refused by the self-connection guard (PublicOnly) at the connect
// layer — the probe surfaces that instead of dialing it. The
// bare-IP pass case is covered at the probe-package level with a
// fake egress dialer (no guard in the way).
func TestManagerProbeLoopbackGuarded(t *testing.T) {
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
			time.Sleep(50 * time.Millisecond)
			c.Close()
		}
	}()
	m := New(config.Default(), "")
	tr := m.Probe(context.Background(), ln.Addr().String())
	if tr.OK() {
		t.Fatalf("loopback probe must be refused by the self-connection guard:\n%s", tr.String())
	}
	if !strings.Contains(tr.String(), "self-connection guard") {
		t.Fatalf("loopback probe must name the guard:\n%s", tr.String())
	}
}

func TestHealthReportWithoutAndWithMonitor(t *testing.T) {
	m, _ := newTestManager(t)
	if _, ok := m.HealthReport(); ok {
		t.Fatal("HealthReport with no monitor must report ok=false")
	}
	if _, ok := m.TrafficSummary(); ok {
		t.Fatal("TrafficSummary with no monitor must report ok=false")
	}
	// P7: with no monitor wired, MonitorSettings reports the
	// persisted settings (defaults, alerts on, when nothing was
	// ever persisted) — the "no monitor in this process" fact is
	// carried by Monitor() == nil, not by faking disabled=true.
	if after, cooldown, disabled := m.MonitorSettings(); after != monitor.DefaultAlertAfter || cooldown != int(monitor.DefaultAlertCooldown/time.Minute) || disabled {
		t.Fatalf("MonitorSettings with no monitor = %d/%d/%v, want defaults enabled", after, cooldown, disabled)
	}
	// P7: an edit with no monitor persists instead of failing —
	// that is how the Bot process configures the gateway monitor.
	if err := m.SetMonitorAlerts(3, 30, nil); err != nil {
		t.Fatalf("SetMonitorAlerts with no monitor must persist: %v", err)
	}

	mon := monitor.New()
	m.SetMonitor(mon)
	mon.RecordForward("DIRECT", true, 500)
	mon.AddEgressTraffic("node1", 100, 200)
	h, ok := m.HealthReport()
	if !ok {
		t.Fatal("HealthReport with a monitor must report ok=true")
	}
	if len(h.Egress) != 1 || h.Egress[0].Name != "DIRECT" {
		t.Fatalf("health must only list live exits, got %+v", h.Egress)
	}
	s, ok := m.TrafficSummary()
	if !ok || s.TotalDown != 0 {
		t.Fatalf("traffic summary = %+v, ok=%v", s, ok)
	}
	// A deleted exit's rows are filtered out of the report.
	if _, err := m.AddExitURI("node1", testSSURI); err != nil {
		t.Fatal(err)
	}
	mon.AddEgressTraffic("node1", 1, 1)
	if err := m.DeleteExit(context.Background(), "node1"); err != nil {
		t.Fatalf("DeleteExit: %v", err)
	}
	h, _ = m.HealthReport()
	for _, e := range h.Egress {
		if e.Name == "node1" {
			t.Fatalf("deleted exit still in health report: %+v", h.Egress)
		}
	}
	after, cooldown, disabled := m.MonitorSettings()
	if after != monitor.DefaultAlertAfter || cooldown != int(monitor.DefaultAlertCooldown/time.Minute) || disabled {
		t.Fatalf("settings = %d/%d/%v, want defaults enabled", after, cooldown, disabled)
	}
	off := true
	if err := m.SetMonitorAlerts(5, 10, &off); err != nil {
		t.Fatalf("SetMonitorAlerts: %v", err)
	}
	after, cooldown, disabled = m.MonitorSettings()
	if after != 5 || cooldown != 10 || !disabled {
		t.Fatalf("settings after set = %d/%d/%v", after, cooldown, disabled)
	}
}

// stubUpdater is a fake self-update backend.
type stubUpdater struct {
	hasUpdate bool
	rel       *Release
	applyOut  string
	versions  []string
}

func (s *stubUpdater) HasUpdate(_ context.Context) (bool, *Release, error) {
	return s.hasUpdate, s.rel, nil
}
func (s *stubUpdater) Apply(_ context.Context, tag string) (string, error) {
	return s.applyOut + " " + tag, nil
}
func (s *stubUpdater) Rollback(_ context.Context, tag string) (string, error) {
	return "rolled back to " + tag, nil
}
func (s *stubUpdater) Versions() []string { return s.versions }

func TestUpdateSeam(t *testing.T) {
	m, _ := newTestManager(t)
	if _, _, err := m.CheckUpdate(context.Background()); err == nil {
		t.Fatal("CheckUpdate with no updater must fail")
	}
	if _, err := m.ApplyUpdate(context.Background(), "v1.3.0"); err == nil {
		t.Fatal("ApplyUpdate with no updater must fail")
	}
	if _, err := m.Rollback(context.Background(), "v1.2.0"); err == nil {
		t.Fatal("Rollback with no updater must fail")
	}
	if m.RollbackVersions() != nil {
		t.Fatal("RollbackVersions with no updater must be nil")
	}
	u := &stubUpdater{hasUpdate: true, rel: &Release{Tag: "v1.3.0"}, applyOut: "applied", versions: []string{"v1.2.0"}}
	m.SetUpdater(u)
	ok, rel, err := m.CheckUpdate(context.Background())
	if err != nil || !ok || rel.Tag != "v1.3.0" {
		t.Fatalf("CheckUpdate = %v, %v, %v", ok, rel, err)
	}
	out, err := m.ApplyUpdate(context.Background(), "v1.3.0")
	if err != nil || out != "applied v1.3.0" {
		t.Fatalf("ApplyUpdate = %q, %v", out, err)
	}
	out, err = m.Rollback(context.Background(), "v1.2.0")
	if err != nil || out != "rolled back to v1.2.0" {
		t.Fatalf("Rollback = %q, %v", out, err)
	}
	if got := m.RollbackVersions(); len(got) != 1 || got[0] != "v1.2.0" {
		t.Fatalf("RollbackVersions = %v", got)
	}
}

func TestReloadRuntimeRestoresEngineOnReloaderFailure(t *testing.T) {
	m, _ := newTestManager(t)
	_ = m.Engine()
	old := m.Engine()
	m.SetRuntimeReloader(func() error { return errors.New("registry boom") })
	if err := m.ReloadRuntime(); err == nil {
		t.Fatal("ReloadRuntime with a failing reloader must fail")
	}
	if got := m.Engine(); got != old {
		t.Fatal("ReloadRuntime must restore the previous engine on failure")
	}
	m.SetRuntimeReloader(func() error { return nil })
	if err := m.ReloadRuntime(); err != nil {
		t.Fatalf("ReloadRuntime with a working reloader: %v", err)
	}
}

func TestSaveAndReloadRollsBackOnSaveFailure(t *testing.T) {
	dir := t.TempDir()
	// The config path sits under a regular file, so Save cannot
	// create its parent directory.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Final = "DIRECT"
	m := New(cfg, filepath.Join(blocker, "5gpn-go.json"))
	prev := m.Snapshot()
	m.mu.Lock()
	m.cfg.Final = "smart"
	err := m.saveAndReloadLocked(prev)
	m.mu.Unlock()
	if err == nil {
		t.Fatal("save under a file must fail")
	}
	if got := m.Snapshot().Final; got != "DIRECT" {
		t.Fatalf("config must roll back to DIRECT, got %q", got)
	}
}

// TestDefaultExitSwitchWithRulesStoreNoDeadlock is the regression
// test for a latent deadlock in the exit-switch path: the switch
// refreshes the compiled table while Manager.mu is held
// (ApplyCurrentExit -> saveAndReloadLocked -> refreshRulesLocked),
// and the refresh must never re-take the lock. The switch must
// complete; a deadlock shows up as the 10s timeout firing.
func TestDefaultExitSwitchWithRulesStoreNoDeadlock(t *testing.T) {
	tree := newD21Tree(t, "local")
	m := tree.mgr
	m.SetRulesStore(tree.store)
	if _, err := m.AddExit("jp1", testSSURI); err != nil {
		t.Fatal(err)
	}
	if err := m.RefreshRules(); err != nil {
		t.Fatalf("RefreshRules: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := m.ApplyCurrentExit(context.Background(), "jp1")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ApplyCurrentExit(jp1): %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ApplyCurrentExit(jp1) deadlocked (table refresh under Manager.mu)")
	}
	if got := m.Snapshot().DefaultExit; got != "jp1" {
		t.Fatalf("DefaultExit = %q, want jp1", got)
	}
	if got := m.Decision("", "telegram.org"); got.Rule != "RULE-SET,telegram,proxy" {
		t.Fatalf("Decision(telegram.org) rule = %q, want RULE-SET,telegram,proxy", got.Rule)
	}
}

func TestReloadRefreshesBuiltinSetsFromCache(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "rulesets")
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	seedBuiltinCache(t, cacheDir, "a.cn\nb.cn\n", "10.0.0.0/8\n")
	m, _ := newTestManager(t)
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if !m.Engine().DomesticRulesReady() {
		t.Fatal("SIGHUP reload must load the cached builtin sets")
	}
	if n := m.Engine().DomainSetLen(ruleset.BuiltinCNDomainName); n != 2 {
		t.Fatalf("cn-domain len = %d, want 2", n)
	}
	// A cache rewrite (new bytes, new mtime) is picked up by the
	// next reload; an unchanged cache is not re-parsed.
	seedBuiltinCache(t, cacheDir, "a.cn\nb.cn\nc.cn\n", "10.0.0.0/8\n")
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if n := m.Engine().DomainSetLen(ruleset.BuiltinCNDomainName); n != 3 {
		t.Fatalf("cn-domain len after cache change = %d, want 3", n)
	}
}

// rulesetServer serves two lists; its content and status can be
// flipped mid-test.
type rulesetServer struct {
	*httptest.Server
	cn, ip string
	code   int
}

func newRulesetServer(t *testing.T, cn, ip string) *rulesetServer {
	t.Helper()
	rs := &rulesetServer{cn: cn, ip: ip, code: http.StatusOK}
	mux := http.NewServeMux()
	mux.HandleFunc("/cn.txt", func(w http.ResponseWriter, r *http.Request) {
		if rs.code != http.StatusOK {
			w.WriteHeader(rs.code)
			return
		}
		_, _ = io.WriteString(w, rs.cn)
	})
	mux.HandleFunc("/cn-ip.txt", func(w http.ResponseWriter, r *http.Request) {
		if rs.code != http.StatusOK {
			w.WriteHeader(rs.code)
			return
		}
		_, _ = io.WriteString(w, rs.ip)
	})
	rs.Server = httptest.NewServer(mux)
	t.Cleanup(rs.Close)
	return rs
}

func TestRulesetRefresher(t *testing.T) {
	cacheDir := t.TempDir()
	rs := newRulesetServer(t, "a.cn\n", "10.0.0.0/8\n")
	sets := []ruleset.BuiltinSet{
		{Name: ruleset.BuiltinCNDomainName, URL: rs.URL + "/cn.txt", Behavior: "domain", IntervalHours: 24},
		{Name: ruleset.BuiltinGeoIPCNName, URL: rs.URL + "/cn-ip.txt", Behavior: "ipcidr", IntervalHours: 24},
	}
	r := NewRulesetRefresher(ruleset.NewFetcher(cacheDir))
	r.Sets = sets
	now := time.Now()
	r.now = func() time.Time { return now }
	var changed []string
	var notices []string
	r.OnChanged = func(load *ruleset.BuiltinLoad) { changed = append(changed, load.Changed...) }
	r.Notify = func(msg string) { notices = append(notices, msg) }

	// First check: never checked → due → fetch → changed.
	load := r.Check(context.Background())
	if !load.Ready() {
		t.Fatalf("first check must load the sets: %+v", load.Failed)
	}
	if len(changed) != 2 {
		t.Fatalf("first check must report both sets changed, got %v", changed)
	}
	// Second check immediately: not due → no refetch, no reload.
	changed = nil
	r.Check(context.Background())
	if len(changed) != 0 {
		t.Fatalf("second check must not reload, got %v", changed)
	}
	// 25h later with identical content: due, but bytes unchanged
	// → no reload.
	now = now.Add(25 * time.Hour)
	r.Check(context.Background())
	if len(changed) != 0 {
		t.Fatalf("identical content must not reload, got %v", changed)
	}
	// Content change 25h later: reload fires.
	rs.cn = "a.cn\nb.cn\n"
	now = now.Add(25 * time.Hour)
	r.Check(context.Background())
	if len(changed) != 1 || changed[0] != ruleset.BuiltinCNDomainName {
		t.Fatalf("content change must reload cn-domain, got %v", changed)
	}
	// Failures: 500s, 2h apart (past the 1h retry gate). The
	// third consecutive failure alerts exactly once per set.
	rs.code = http.StatusInternalServerError
	for i := 0; i < 3; i++ {
		now = now.Add(2 * time.Hour)
		r.Check(context.Background())
	}
	if len(notices) != 2 {
		t.Fatalf("expected one failure alert per set, got %v", notices)
	}
	for _, n := range notices {
		if !strings.Contains(n, "连续 3 次") {
			t.Fatalf("failure alert must name the 3-streak: %q", n)
		}
	}
	// A fourth failure: still one alert per set (already alerted).
	now = now.Add(2 * time.Hour)
	r.Check(context.Background())
	if len(notices) != 2 {
		t.Fatalf("alerts must not repeat while failing, got %v", notices)
	}
	// Recovery: the next successful check sends one recovery
	// notice per set and clears the alert state.
	rs.code = http.StatusOK
	now = now.Add(2 * time.Hour)
	r.Check(context.Background())
	if len(notices) != 4 {
		t.Fatalf("expected two recovery notices, got %v", notices)
	}
	for _, n := range notices[2:] {
		if !strings.Contains(n, "已恢复") {
			t.Fatalf("recovery notice must say 已恢复: %q", n)
		}
	}
}
