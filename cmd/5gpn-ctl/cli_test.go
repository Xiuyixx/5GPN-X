package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/dns"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/service"
	"github.com/Xiuyixx/5GPN-X/internal/version"
)

// fakeSystemctl records systemctl calls and answers Status /
// UnitFileExists from preset maps. No real systemctl is ever run.
type fakeSystemctl struct {
	mu        sync.Mutex
	calls     []string
	states    map[string]string
	unitFiles map[string]bool
	// restartErr makes Restart fail (D30 test seam: a failed gateway
	// restart after a rule change must surface as an error).
	restartErr error
	// reloadErr makes Reload fail (N6 test seam: a failed hot
	// reload must fall back to a restart).
	reloadErr error
	// downAfterRestart makes a successful Restart leave the unit
	// inactive (the gateway did not come back up): the restart
	// fallback must verify the gateway is up before reporting
	// success.
	downAfterRestart bool
	// onReload simulates the gateway publishing its live exit
	// after a reload/restart (1.2.12: the gateway writes the
	// live-exit file in Manager.Reload and at startup, and
	// --set-exit verifies it). newTestEnv wires it to publish
	// the just-switched current exit; a test clears it to
	// simulate a gateway whose reload never lands.
	onReload func()
}

func newFakeSystemctl() *fakeSystemctl {
	return &fakeSystemctl{states: map[string]string{}, unitFiles: map[string]bool{}}
}

func (f *fakeSystemctl) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeSystemctl) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeSystemctl) DaemonReload(ctx context.Context) error {
	f.record("daemon-reload")
	return nil
}
func (f *fakeSystemctl) Enable(ctx context.Context, unit string, now bool) error {
	call := "enable " + unit
	if now {
		call = "enable --now " + unit
	}
	f.record(call)
	return nil
}
func (f *fakeSystemctl) Disable(ctx context.Context, unit string, now bool) error {
	call := "disable " + unit
	if now {
		call = "disable --now " + unit
	}
	f.record(call)
	return nil
}
func (f *fakeSystemctl) Start(ctx context.Context, unit string) error {
	f.record("start " + unit)
	return nil
}
func (f *fakeSystemctl) Stop(ctx context.Context, unit string) error {
	f.record("stop " + unit)
	return nil
}
func (f *fakeSystemctl) Restart(ctx context.Context, unit string) error {
	f.record("restart " + unit)
	if f.downAfterRestart {
		f.mu.Lock()
		f.states[unit] = "inactive"
		f.mu.Unlock()
	}
	if f.restartErr == nil && !f.downAfterRestart && f.onReload != nil {
		f.onReload()
	}
	return f.restartErr
}
func (f *fakeSystemctl) Reload(ctx context.Context, unit string) error {
	f.record("reload " + unit)
	if f.reloadErr == nil && f.onReload != nil {
		f.onReload()
	}
	return f.reloadErr
}
func (f *fakeSystemctl) Status(ctx context.Context, unit string) string {
	f.record("is-active " + unit)
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.states[unit]; ok {
		return s
	}
	return "unknown"
}
func (f *fakeSystemctl) UnitFileExists(ctx context.Context, unit string) bool {
	f.record("list-unit-files " + unit)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.unitFiles[unit]
}

// fakeDataplane implements DataplaneManager without a sing-box binary.
// Instances are real (never started) process.Instances so Running()
// and friends behave; Add only records the registration.
type fakeDataplane struct {
	mu        sync.Mutex
	instances map[string]*process.Instance
	added     []string
	removed   []string
}

func newFakeDataplane() *fakeDataplane {
	return &fakeDataplane{instances: map[string]*process.Instance{}}
}

func (f *fakeDataplane) Add(ctx context.Context, name string, mapped outbounds.Mapped) (*process.Instance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.added = append(f.added, name)
	configPath := filepath.Join(os.TempDir(), "5gpn-ctl-test-"+name+".json")
	_ = os.WriteFile(configPath, []byte("{}\n"), 0o600)
	inst, err := process.NewInstance(process.Config{
		Name:       name,
		BinaryPath: "/bin/sleep",
		ConfigPath: configPath,
		// Never run a real binary: the fake instance is a long-lived
		// sleep, and the sing-box check preflight is skipped.
		SkipCheck: true,
		Command: func(name string, args ...string) *exec.Cmd {
			return exec.Command("sleep", "30")
		},
	})
	if err != nil {
		return nil, err
	}
	f.instances[name] = inst
	return inst, nil
}
func (f *fakeDataplane) Remove(ctx context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, name)
	delete(f.instances, name)
	return nil
}
func (f *fakeDataplane) Get(name string) (*process.Instance, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	inst, ok := f.instances[name]
	return inst, ok
}

// BridgeLive mirrors Get for the fake: a registered instance is
// live exactly when it reports Running; an unregistered name is
// determinately not live (known=true), so exitLink falls through
// to "down" rather than "unknown" in tests.
func (f *fakeDataplane) BridgeLive(name string) (live, known bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	inst, ok := f.instances[name]
	if !ok || inst == nil {
		return false, true
	}
	return inst.Running(), true
}
func (f *fakeDataplane) HealthAll(ctx context.Context) map[string]process.HealthStatus {
	return map[string]process.HealthStatus{}
}

// testEnv is a CLI wired to a temporary directory tree: real
// manage.Manager, rules.Store and service.Manager (fake systemctl),
// recording fakes for the operations that need the network or
// certbot.
type testEnv struct {
	dir        string
	confDir    string
	exitsDir   string
	wgDir      string
	rulesFile  string
	mosdnsDir  string
	wwwDir     string
	systemdDir string
	cli        *CLI
	out        *bytes.Buffer
	errOut     *bytes.Buffer
	ctl        *fakeSystemctl
	mgr        *manage.Manager
	store      *rules.Store
	svc        *service.Manager

	// recording fakes
	updateRulesCalls int
	updateRulesModes [][2]bool // {offline, renderOnly} per call
	renewCertCalls   int
	setDotDomains    []string
	setDNSCalls      [][2]string
	setupTgBotCalls  int
	setupWACalls     int
	iosCalls         int
	uninstallCalls   int
}

// fakeRulesetRoundTripper serves a minimal valid rule list for the
// one remote rule set the built-in defaults merge (the Speedtest
// list), and 404s every other URL, so rule compilation never
// touches the network. DefaultRulesText always merges that
// remote RULE-SET, so a nil store Client would fetch it over the
// real network and every rule write would fail offline. No ctl
// test depends on the fetched content (there are no GEOSITE/GEOIP
// rules in these tests), so one canned domain suffices — and an
// arbitrary remote URL must still fail, the way it does with no
// network, so a user-added remote RULE-SET is still rejected.
type fakeRulesetRoundTripper struct{}

func (fakeRulesetRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() == "https://clashios.app/static/rules/speedtest-domain-set.yaml" {
		return &http.Response{
			Status:     "200 OK",
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("DOMAIN-SUFFIX,speedtest.net\n")),
			Request:    req,
		}, nil
	}
	return &http.Response{
		Status:     "404 Not Found",
		StatusCode: http.StatusNotFound,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("not found")),
		Request:    req,
	}, nil
}

func fakeRulesetClient() *http.Client {
	return &http.Client{Transport: fakeRulesetRoundTripper{}}
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	e := &testEnv{
		dir:        dir,
		confDir:    filepath.Join(dir, "opt/5gpn/etc"),
		exitsDir:   filepath.Join(dir, "etc/5gpn/exits"),
		wgDir:      filepath.Join(dir, "etc/wireguard"),
		rulesFile:  filepath.Join(dir, "etc/5gpn/rules.conf"),
		mosdnsDir:  filepath.Join(dir, "etc/mosdns"),
		wwwDir:     filepath.Join(dir, "opt/5gpn/www"),
		systemdDir: filepath.Join(dir, "etc/systemd/system"),
		out:        &bytes.Buffer{},
		errOut:     &bytes.Buffer{},
		ctl:        newFakeSystemctl(),
	}
	legacy := migrate.Paths{
		ConfDir: e.confDir, ExitsDir: e.exitsDir, Rules: e.rulesFile,
		WireGuardDir: e.wgDir, MosDNSDir: e.mosdnsDir,
	}
	configPath := filepath.Join(e.confDir, "5gpn-go.json")
	mgr, err := manage.Open(manage.Paths{Config: configPath, ExitsDir: e.exitsDir, Legacy: legacy})
	if err != nil {
		t.Fatalf("manage.Open: %v", err)
	}
	e.mgr = mgr
	// 1.2.12: a successful reload/restart publishes the live
	// exit, the way the real gateway does (Manager.Reload /
	// startup). --set-exit verifies it, so the fake must act
	// like a healthy gateway; a test clears the hook to
	// simulate a reload that never lands.
	e.ctl.onReload = func() {
		if cur, err := mgr.ExitStore().CurrentExit(); err == nil {
			_ = mgr.PublishLiveExit(cur)
		}
	}
	// Hermetic rule sets: seed the minimal domestic cache into
	// the store's cache dir and point the manager's
	// domestic-rules gate at it (PGW_RULESET_CACHE), so exit
	// switches pass without /etc/5gpn or the network. The
	// store also gets a fake rule-set client so the builtin
	// remote RULE-SET in DefaultRulesText resolves offline.
	cacheDir := filepath.Join(dir, "etc/5gpn/rulesets")
	seedBuiltinCache(t, cacheDir)
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	store := rules.NewStore()
	store.RulesPath = e.rulesFile
	store.DefaultPath = ""
	store.KeepPath = filepath.Join(dir, "etc/5gpn/keep-categories")
	store.DirectPath = filepath.Join(dir, "etc/5gpn/direct-categories")
	store.LockFile = filepath.Join(dir, "run/lock/5gpn-routing.lock")
	store.RulesetCache = cacheDir
	store.Client = fakeRulesetClient()
	store.CurrentExit = filepath.Join(e.confDir, "current-exit")
	store.ExitExists = func(name string) bool { return mgr.ExitStore().Exists(name) }
	store.ListExits = func() []string {
		names, _ := mgr.ExitStore().Names()
		return names
	}
	e.store = store
	// Production wiring (deps.go OpenManager): the manager's
	// decision table compiles from this store, so --add-rule's
	// effect explanation (Manager.ExplainRule) sees the new rule.
	mgr.SetRulesStore(store)

	cfg := service.Defaults()
	cfg.BaseDir = filepath.Join(dir, "opt/5gpn")
	cfg.ConfDir = e.confDir
	cfg.BinDir = filepath.Join(dir, "opt/5gpn/bin")
	cfg.WWWDir = e.wwwDir
	cfg.SystemdDir = e.systemdDir
	cfg.GoBinary = filepath.Join(dir, "opt/5gpn/bin/5gpn-go")
	cfg.GoConfigPath = configPath
	cfg.DomainFile = filepath.Join(e.confDir, ".domain")
	cfg.CurrentExitFile = filepath.Join(e.confDir, "current-exit")
	cfg.CacheSizeFile = filepath.Join(e.mosdnsDir, ".cache_size")
	cfg.TgBotEnvFile = filepath.Join(e.confDir, "tgbot.env")
	cfg.MgmtPath = filepath.Join(dir, "opt/5gpn/bin/5gpn-ctl")
	cfg.RenewalHooksDir = filepath.Join(dir, "etc/letsencrypt/renewal-hooks")
	e.svc = service.NewManager(cfg, e.ctl).
		WithPortProbe(func(ctx context.Context, proto, address string) (string, error) {
			return "listening", nil
		}).
		WithVersionFunc(func(ctx context.Context) (string, error) { return "5gpn-go dev", nil })

	e.cli = &CLI{
		Out:          e.out,
		ErrOut:       e.errOut,
		Stdin:        strings.NewReader(""),
		LookupEnv:    func(string) string { return "" },
		AllowNonRoot: true,
		// 1.2.12: shrink the live-exit verification poll so a
		// failure-path --set-exit does not wait the production
		// 10s.
		LiveExitPoll: manage.LiveExitPoll{
			Interval:  10 * time.Millisecond,
			Timeout:   100 * time.Millisecond,
			Freshness: 2 * time.Second,
		},
		OpenManager: func() (*manage.Manager, error) { return mgr, nil },
		RulesStore:  func() *rules.Store { return store },
		Services:    e.svc,
		PublicIP:    func(ctx context.Context) (string, error) { return "1.2.3.4", nil },
		UpdateRules: func(ctx context.Context, offline, renderOnly bool) error {
			e.updateRulesCalls++
			e.updateRulesModes = append(e.updateRulesModes, [2]bool{offline, renderOnly})
			return nil
		},
		RenewCert: func(ctx context.Context) error {
			e.renewCertCalls++
			return nil
		},
		SetDoTDomain: func(ctx context.Context, domain string, force bool) error {
			e.setDotDomains = append(e.setDotDomains, domain)
			return nil
		},
		SetDNS: func(ctx context.Context, remote, local string) (dns.UpstreamResult, error) {
			e.setDNSCalls = append(e.setDNSCalls, [2]string{remote, local})
			return dns.UpstreamResult{Remote: []string{"1.1.1.1"}, Local: []string{"101.226.4.6"}}, nil
		},
		SetupTgBot: func(ctx context.Context) error {
			e.setupTgBotCalls++
			return nil
		},
		SetupWhatsApp: func(ctx context.Context) error {
			e.setupWACalls++
			return nil
		},
		RegenerateIOS: func(ctx context.Context) (string, error) {
			e.iosCalls++
			return "http://dns.example.com:8111/ios-dot.mobileconfig", nil
		},
		Uninstall: func(ctx context.Context) error {
			e.uninstallCalls++
			return nil
		},
	}
	return e
}

func (e *testEnv) run(args ...string) int {
	e.out.Reset()
	e.errOut.Reset()
	return e.cli.Run(context.Background(), args)
}

func (e *testEnv) writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const ssURI = "ss://aes-256-gcm:password123@example.com:8388#SS-Plain"

// TestVersionCommand: `5gpn-ctl version` / `--version` print the
// binary version (the self-update backend verifies the swapped-in
// 5gpn-ctl by running `<binary> version`, the same shape as
// `5gpn-go version`; without this the post-update version check
// cannot see 5gpn-ctl at all — M3).
func TestVersionCommand(t *testing.T) {
	e := newTestEnv(t)
	want := "5gpn-ctl " + version.Version + "\n"
	for _, args := range [][]string{{"version"}, {"--version"}} {
		if code := e.run(args...); code != exitOK {
			t.Fatalf("%v: got exit %d, want 0 (stderr %q)", args, code, e.errOut.String())
		}
		if e.out.String() != want {
			t.Fatalf("%v: output %q, want %q", args, e.out.String(), want)
		}
	}
	if code := e.run("version", "extra"); code != exitUsage {
		t.Fatalf("version extra: got exit %d, want %d", code, exitUsage)
	}
}

func TestHelpAndUnknown(t *testing.T) {
	e := newTestEnv(t)
	for _, args := range [][]string{{"-h"}, {"--help"}, {"help"}} {
		if code := e.run(args...); code != exitOK {
			t.Fatalf("%v: got exit %d, want 0 (stderr %q)", args, code, e.errOut.String())
		}
		if !strings.Contains(e.out.String(), "--status") || !strings.Contains(e.out.String(), "--uninstall") {
			t.Fatalf("%v: usage missing options: %q", args, e.out.String())
		}
	}
	if code := e.run("--bogus"); code != exitUsage {
		t.Fatalf("--bogus: got exit %d, want %d", code, exitUsage)
	}
	if code := e.run("--status", "extra"); code != exitUsage {
		t.Fatalf("--status extra: got exit %d, want %d", code, exitUsage)
	}
	if code := e.run("--set-exit"); code != exitUsage {
		t.Fatalf("--set-exit (no arg): got exit %d, want %d", code, exitUsage)
	}
	if code := e.run("--set-exit", "a", "b"); code != exitUsage {
		t.Fatalf("--set-exit (extra arg): got exit %d, want %d", code, exitUsage)
	}
}

// TestDispatchAll covers the argument parsing and dispatch of all
// options (plus --upgrade/-ios/help): each must reach its handler
// (exit 0 with the recording fake, or a real handler) rather than
// falling through to usage/install.
func TestDispatchAll(t *testing.T) {
	e := newTestEnv(t)
	// Seed state the handlers need.
	e.writeFile(t, e.rulesFile, "DOMAIN-SUFFIX,example.com,proxy\nFINAL,direct\n")
	rulesetFile := filepath.Join(e.dir, "set.yaml")
	e.writeFile(t, rulesetFile, "payload:\n  - '+.example.net'\n")
	if code := e.run("--add-exit", "node1", ssURI); code != exitOK {
		t.Fatalf("--add-exit: exit %d: %s", code, e.errOut.String())
	}

	cases := []struct {
		args []string
		want int
	}{
		{[]string{"--status"}, exitOK},
		{[]string{"--update-rules"}, exitOK},
		{[]string{"--renew-cert"}, exitOK},
		{[]string{"--set-dot-domain", "dns.example.com"}, exitOK},
		{[]string{"--set-dot-domain-force", "dns.example.com"}, exitOK},
		{[]string{"--set-dns", "1.1.1.1,8.8.8.8"}, exitOK},
		{[]string{"--set-dns", "1.1.1.1", "101.226.4.6"}, exitOK},
		{[]string{"--list-exits"}, exitOK},
		{[]string{"--check-exits"}, exitOK},
		{[]string{"--add-exit", "node2", ssURI}, exitOK},
		{[]string{"--rename-exit", "node2", "node2b"}, exitOK},
		{[]string{"--set-exit", "node1"}, exitOK},
		{[]string{"--set-exit", "local"}, exitOK},
		{[]string{"--del-exit", "node2b"}, exitOK},
		{[]string{"--set-rules", e.rulesFile}, exitOK},
		{[]string{"--show-rules"}, exitOK},
		{[]string{"--add-rule", "DOMAIN-SUFFIX,added.example,proxy"}, exitOK},
		{[]string{"--add-ruleset", rulesetFile, "proxy"}, exitOK},
		{[]string{"--proxy-domain", "proxy.example", "direct"}, exitOK},
		{[]string{"--setup-tgbot"}, exitOK},
		{[]string{"--setup-whatsapp"}, exitOK},
		{[]string{"--probe", "127.0.0.1:9"}, exitErr},
		{[]string{"--uninstall"}, exitOK},
		{[]string{"-ios"}, exitOK},
	}
	for _, tc := range cases {
		if code := e.run(tc.args...); code != tc.want {
			t.Errorf("%v: got exit %d, want %d (out %q err %q)", tc.args, code, tc.want, e.out.String(), e.errOut.String())
		}
	}
	if e.updateRulesCalls != 1 || e.renewCertCalls != 1 || e.setupTgBotCalls != 1 || e.setupWACalls != 1 || e.iosCalls != 1 || e.uninstallCalls != 1 {
		t.Errorf("delegated calls: update=%d renew=%d tgbot=%d wa=%d ios=%d uninstall=%d",
			e.updateRulesCalls, e.renewCertCalls, e.setupTgBotCalls, e.setupWACalls, e.iosCalls, e.uninstallCalls)
	}
	if len(e.setDotDomains) != 2 || len(e.setDNSCalls) != 2 {
		t.Errorf("dot-domain calls %v, dns calls %v", e.setDotDomains, e.setDNSCalls)
	}
	// --import-rules needs a real file; run it separately.
	importFile := filepath.Join(e.dir, "list.txt")
	e.writeFile(t, importFile, "DOMAIN-SUFFIX,example.com,AI\nDOMAIN-SUFFIX,example.org,AI\n")
	if code := e.run("--import-rules", importFile); code != exitOK {
		t.Fatalf("--import-rules: exit %d: %s", code, e.errOut.String())
	}
}

func TestNoArgInstallAndUpgradeUnwired(t *testing.T) {
	e := newTestEnv(t)
	// No Installer wired: both paths must fail with a clear error,
	// not silently run an install.
	if code := e.run(); code != exitErr {
		t.Fatalf("no args: got exit %d, want %d", code, exitErr)
	}
	if !strings.Contains(e.errOut.String(), "installer is not wired") {
		t.Fatalf("no args: stderr %q", e.errOut.String())
	}
	if code := e.run("--upgrade"); code != exitErr {
		t.Fatalf("--upgrade: got exit %d, want %d", code, exitErr)
	}
	// With an installer wired, both succeed.
	installed, upgraded := 0, 0
	e.cli.Installer = installerFunc{
		install: func(ctx context.Context) error { installed++; return nil },
		upgrade: func(ctx context.Context) error { upgraded++; return nil },
	}
	if code := e.run(); code != exitOK {
		t.Fatalf("no args with installer: exit %d: %s", code, e.errOut.String())
	}
	if code := e.run("--upgrade"); code != exitOK {
		t.Fatalf("--upgrade with installer: exit %d: %s", code, e.errOut.String())
	}
	if installed != 1 || upgraded != 1 {
		t.Fatalf("installer calls: install=%d upgrade=%d", installed, upgraded)
	}
}

type installerFunc struct {
	install func(context.Context) error
	upgrade func(context.Context) error
}

func (f installerFunc) Install(ctx context.Context) error { return f.install(ctx) }
func (f installerFunc) Upgrade(ctx context.Context) error { return f.upgrade(ctx) }

func TestUsageErrorsAreExit2(t *testing.T) {
	e := newTestEnv(t)
	bad := [][]string{
		{"--add-exit"},
		{"--rename-exit", "only-one"},
		{"--set-dot-domain"},
		{"--set-dns"},
		{"--add-rule"},
		{"--add-ruleset", "only-one"},
		{"--import-rules"},
		{"--show-policy"},
		{"--set-policy", "Proxy", "direct"},
		{"--del-policy", "Proxy"},
		{"--rename-policy", "Proxy", "Proxy2"},
		{"--proxy-domain", "only-one"},
		{"--renew-cert", "extra"},
		{"--uninstall", "extra"},
		{"-ios", "extra"},
		{"--unknown-option"},
	}
	for _, args := range bad {
		if code := e.run(args...); code != exitUsage {
			t.Errorf("%v: got exit %d, want %d (err %q)", args, code, exitUsage, e.errOut.String())
		}
	}
}

func TestExecutionFailureIsExit1(t *testing.T) {
	e := newTestEnv(t)
	// Unknown exit / unknown target: the delegate fails, exit 1 with
	// a diagnosable error on stderr.
	if code := e.run("--set-exit", "no-such-exit"); code != exitErr {
		t.Fatalf("--set-exit unknown: exit %d, want %d", code, exitErr)
	}
	if e.errOut.String() == "" {
		t.Fatal("--set-exit unknown: no error on stderr")
	}
	if code := e.run("--del-exit", "no-such-exit"); code != exitErr {
		t.Fatalf("--del-exit unknown: exit %d, want %d", code, exitErr)
	}
	// A failing delegate is reported, not swallowed.
	e.cli.UpdateRules = func(ctx context.Context, offline, renderOnly bool) error {
		return fmt.Errorf("boom: network down")
	}
	if code := e.run("--update-rules"); code != exitErr {
		t.Fatalf("--update-rules failing delegate: exit %d, want %d", code, exitErr)
	}
	if !strings.Contains(e.errOut.String(), "boom") {
		t.Fatalf("--update-rules failing delegate: stderr %q", e.errOut.String())
	}
}
