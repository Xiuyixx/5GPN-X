package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/bot"
	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/install"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/version"
)

// TestRuntimeConfigFor pins the M12 runAll wiring: the durable
// config maps onto install.RuntimeConfig — Gateway listen addresses
// pass through (empty means the runtime's :80/:443 default), QUIC
// runs in-process only when enabled, DNS is skipped without a DoT
// listen address, and the manager + service manager are wired.
func TestRuntimeConfigFor(t *testing.T) {
	m := manage.New(config.Default(), "")
	cfg := config.Default()
	cfg.Gateway = config.GatewayConfig{HTTPListen: "127.0.0.1:8080", TLSListen: "127.0.0.1:8443"}
	cfg.DNS.DoTListen = "127.0.0.1:8853"
	cfg.DNS.GatewayIP = "203.0.113.10"
	cfg.QUIC.Enabled = true
	cfg.QUIC.Listen = "127.0.0.1:4443"
	cfg.QUIC.DNSFile = "/var/lib/5gpn-quic/remote-dns"

	rc := runtimeConfigFor(m, cfg)
	if rc.Manager != m {
		t.Error("runtime config must carry the manager")
	}
	if rc.Services == nil {
		t.Error("runtime config must carry a service manager (legacy sing-box stopper)")
	}
	if rc.Gateway.HTTPListen != "127.0.0.1:8080" || rc.Gateway.TLSListen != "127.0.0.1:8443" {
		t.Errorf("gateway = %+v, want the configured listen addresses", rc.Gateway)
	}
	if rc.DNS.DoTListen != "127.0.0.1:8853" || rc.DNS.GatewayIP != "203.0.113.10" {
		t.Errorf("dns = %+v", rc.DNS)
	}
	if rc.QUIC.Listen != "127.0.0.1:4443" || rc.QUIC.DNSFile != "/var/lib/5gpn-quic/remote-dns" || rc.QUIC.GatewayIP != "203.0.113.10" {
		t.Errorf("quic = %+v, want the in-process server config", rc.QUIC)
	}

	// QUIC disabled: no listen address, so the runtime skips the
	// QUIC server entirely (the old external quic-proxy binary
	// field is ignored — there is no subprocess anymore).
	cfg.QUIC.Enabled = false
	if rc := runtimeConfigFor(m, cfg); rc.QUIC.Listen != "" {
		t.Errorf("disabled QUIC must not configure a listen address, got %q", rc.QUIC.Listen)
	}
	// Empty gateway: the addresses stay empty here — the
	// production :80/:443 default is applied inside
	// install.Runtime, not in this mapping.
	cfg.Gateway = config.GatewayConfig{}
	if rc := runtimeConfigFor(m, cfg); rc.Gateway.HTTPListen != "" || rc.Gateway.TLSListen != "" {
		t.Errorf("empty gateway must pass through empty, got %+v", rc.Gateway)
	}
}

// TestRuntimeConfigForBuildsRuntime proves the mapped config
// actually assembles: Gateway-only when QUIC/DNS are off, plus the
// QUIC server when enabled — without binding anything.
func TestRuntimeConfigForBuildsRuntime(t *testing.T) {
	m := manage.New(config.Default(), "")
	cfg := config.Default()
	// The fresh-install default has QUIC enabled; disable it here
	// so this half proves the Gateway-only shape.
	cfg.QUIC.Enabled = false
	cfg.Gateway = config.GatewayConfig{HTTPListen: "127.0.0.1:0"}
	rt, err := install.NewRuntime(runtimeConfigFor(m, cfg))
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	if rt.Gateway() == nil {
		t.Error("gateway should be built")
	}
	if rt.QUICServer() != nil {
		t.Error("QUIC server should be skipped when QUIC is disabled")
	}
	if rt.DNS() == nil {
		// DNS is skipped without a DoT listen address; this is
		// the expected shape, not a failure.
		t.Log("DNS skipped without a DoT listen address (expected)")
	}
	if rt.Engine() == nil {
		t.Error("sing-box engine should be built")
	}

	cfg.QUIC.Enabled = true
	cfg.QUIC.Listen = "127.0.0.1:0"
	rt, err = install.NewRuntime(runtimeConfigFor(m, cfg))
	if err != nil {
		t.Fatalf("NewRuntime with QUIC: %v", err)
	}
	if rt.QUICServer() == nil {
		t.Error("QUIC server should be built when QUIC is enabled")
	}
}

// TestGatewayConfigRoundTrip keeps the new gateway field durable
// across Save/Load (JSON-compatible, omitempty).
func TestGatewayConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "5gpn-go.json")
	cfg := config.Default()
	cfg.Gateway = config.GatewayConfig{HTTPListen: "0.0.0.0:80", TLSListen: "0.0.0.0:443"}
	if err := cfg.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Gateway != cfg.Gateway {
		t.Errorf("gateway round trip = %+v, want %+v", got.Gateway, cfg.Gateway)
	}
	// An old config file without the field loads with empty
	// gateway addresses (the runtime default applies).
	cfg.Gateway = config.GatewayConfig{}
	if err := cfg.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err = config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Gateway.HTTPListen != "" || got.Gateway.TLSListen != "" {
		t.Errorf("gateway without the field = %+v, want empty", got.Gateway)
	}
}

// TestWatchReloadSignalsOnSIGHUP (N6) proves the gateway-side half
// of the hot reload end to end in one process: the rules file is
// rewritten the way another process (5gpn-ctl) would rewrite it,
// SIGHUP is sent to this process, and the next Decision sees the
// new rule — same PID, no restart, no explicit Reload call.
func TestWatchReloadSignalsOnSIGHUP(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "current-exit"), []byte("smart\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rulesPath := filepath.Join(dir, "rules.conf")
	if err := os.WriteFile(rulesPath, []byte("DOMAIN-SUFFIX,example.com,direct\nFINAL,direct\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	defaultPath := filepath.Join(dir, "rules-default.conf")
	if err := os.WriteFile(defaultPath, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy-map.conf")
	if err := os.WriteFile(policyPath, []byte("Proxy=direct\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := manage.Open(manage.Paths{
		Config:   filepath.Join(confDir, "5gpn-go.json"),
		ExitsDir: filepath.Join(dir, "exits"),
		Legacy: migrate.Paths{
			ConfDir:      confDir,
			ExitsDir:     filepath.Join(dir, "exits"),
			Rules:        rulesPath,
			WireGuardDir: filepath.Join(dir, "wg"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	store := rules.NewStore()
	store.RulesPath = rulesPath
	store.DefaultPath = defaultPath
	store.LockFile = filepath.Join(dir, "routing.lock")
	store.RulesetCache = filepath.Join(dir, "rulesets")
	store.CurrentExit = filepath.Join(confDir, "current-exit")
	m.SetRulesStore(store)
	if err := m.RefreshRules(); err != nil {
		t.Fatalf("RefreshRules: %v", err)
	}
	if d := m.Decision("", "blocked.example"); d.Rule != "FINAL" {
		t.Fatalf("setup: Decision(blocked.example) = %+v, want FINAL", d)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watchReloadSignals(ctx, m)

	// Another process (5gpn-ctl) rewrites the rules file, then
	// signals the gateway — exactly the production sequence.
	if err := os.WriteFile(rulesPath, []byte("DOMAIN-SUFFIX,blocked.example,block\nFINAL,direct\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	if err := syscall.Kill(pid, syscall.SIGHUP); err != nil {
		t.Fatalf("kill SIGHUP: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if d := m.Decision("", "blocked.example"); d.Action == "REJECT" && d.Rule == "DOMAIN-SUFFIX,blocked.example,block" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after SIGHUP: Decision(blocked.example) = %+v, want REJECT via the new rule (PID %d, no restart)", m.Decision("", "blocked.example"), pid)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := os.Getpid(); got != pid {
		t.Fatalf("PID changed %d -> %d (a reload must not restart the process)", pid, got)
	}
}

// TestRunIOSProfileDispatch pins the run-ios-profile wiring
// (5gpn-ios-profile@.service ExecStart): the command must reach the
// profile server instead of falling through to "unknown command".
// Forcing listen mode with no address makes the server fail fast
// with its own error, which proves dispatch happened. The config
// path is deliberately nonexistent: the profile server needs no
// runtime config, so dispatch must not open (or create) it.
func TestRunIOSProfileDispatch(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WWW_DIR", dir)
	t.Setenv("PGW_IOS_PROFILE_INETD", "0") // force listen mode
	t.Setenv("PGW_IOS_PROFILE_LISTEN", "") // no address: fail fast
	configPath := filepath.Join(dir, "5gpn-go.json")

	err := run("run-ios-profile", nil, configPath)
	if err == nil {
		t.Fatal("run(run-ios-profile) = nil, want the profile server's no-address error")
	}
	if strings.Contains(err.Error(), "unknown command") {
		t.Fatalf("run(run-ios-profile) = %v, want dispatch to the profile server, not unknown command", err)
	}
	if !strings.Contains(err.Error(), "no listen address") {
		t.Fatalf("run(run-ios-profile) = %v, want the profile server's no-listen-address error", err)
	}
	if _, statErr := os.Stat(configPath); !os.IsNotExist(statErr) {
		t.Errorf("run-ios-profile created/touched the runtime config %s (want it untouched: the profile server needs no config)", configPath)
	}
}

// TestRunIOSProfileStdio serves one real request end to end through
// run("run-ios-profile"), the way systemd socket activation does:
// stdin/stdout is the client connection (PGW_IOS_PROFILE_INETD=1
// forces that mode). It writes GET / to the process stdin and
// expects the www index.html back on stdout, then a clean return.
func TestRunIOSProfileStdio(t *testing.T) {
	dir := t.TempDir()
	const indexBody = "<!doctype html><html><body><h1>5GPN-X</h1></body></html>\n"
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(indexBody), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WWW_DIR", dir)
	t.Setenv("PGW_IOS_PROFILE_INETD", "1") // force inetd/stdio mode
	t.Setenv("PGW_IOS_PROFILE_LISTEN", "")

	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdinR.Close()
	defer stdinW.Close()
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdoutR.Close()
	defer stdoutW.Close()

	oldStdin, oldStdout := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = stdinR, stdoutW
	errCh := make(chan error, 1)
	go func() { errCh <- run("run-ios-profile", nil, filepath.Join(dir, "5gpn-go.json")) }()

	// Write the request, then read the response — all while stdio
	// is swapped. Assertions run after stdin/stdout are restored
	// so failures are reported normally. The read deadline keeps
	// a silent server from hanging the test: if no response
	// arrives, ReadResponse fails instead of blocking forever.
	if err := stdoutR.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		os.Stdin, os.Stdout = oldStdin, oldStdout
		t.Fatal(err)
	}
	if _, err := io.WriteString(stdinW, "GET / HTTP/1.1\r\nHost: example\r\n\r\n"); err != nil {
		os.Stdin, os.Stdout = oldStdin, oldStdout
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, "/", nil)
	if err != nil {
		os.Stdin, os.Stdout = oldStdin, oldStdout
		t.Fatal(err)
	}
	resp, respErr := http.ReadResponse(bufio.NewReader(stdoutR), req)
	var body []byte
	var status int
	var contentType string
	if respErr == nil {
		status = resp.StatusCode
		contentType = resp.Header.Get("Content-Type")
		body, respErr = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	var runErr error
	select {
	case runErr = <-errCh:
	case <-time.After(10 * time.Second):
		runErr = fmt.Errorf("run-ios-profile did not return after one stdio request")
	}
	os.Stdin, os.Stdout = oldStdin, oldStdout

	if respErr != nil {
		t.Fatalf("reading stdio response: %v", respErr)
	}
	if status != http.StatusOK {
		t.Fatalf("stdio status = %d, want 200", status)
	}
	if contentType != "text/html; charset=utf-8" {
		t.Fatalf("stdio Content-Type = %q, want text/html; charset=utf-8", contentType)
	}
	if string(body) != indexBody {
		t.Fatalf("stdio body = %q, want %q", string(body), indexBody)
	}
	if runErr != nil {
		t.Fatalf("run(run-ios-profile) = %v, want nil after one stdio request", runErr)
	}
}

// TestNilOnCancel pins the N7 clean-shutdown rule: a cancelled
// context is the normal SIGINT/SIGTERM stop signal, not an error, so
// it must map to nil (no "error: context canceled", exit 0); real
// errors pass through unchanged.
func TestNilOnCancel(t *testing.T) {
	if err := nilOnCancel(nil); err != nil {
		t.Errorf("nilOnCancel(nil) = %v, want nil", err)
	}
	if err := nilOnCancel(context.Canceled); err != nil {
		t.Errorf("nilOnCancel(context.Canceled) = %v, want nil", err)
	}
	want := errors.New("bind failure")
	if err := nilOnCancel(want); !errors.Is(err, want) {
		t.Errorf("nilOnCancel(real error) = %v, want %v", err, want)
	}
}

// seedDomesticCache writes minimal valid domestic rule sets
// (cn-domain + geoip:cn) into dir, the same files the other
// hermetic tests seed. Enough for the gateway startup hook
// (refreshBuiltinSets) to load the sets from cache instead of
// reporting "not ready" and trying a network refresh.
func seedDomesticCache(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cn-domain.list"), []byte("example.cn\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip_cn.list"), []byte("10.0.0.0/8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// runAllManager builds a Manager over temp-dir paths with cfg
// saved to disk, and seeds a minimal domestic ruleset cache
// (PGW_RULESET_CACHE) for the gateway startup hook.
//
// runAllContext otherwise reads the production current-exit
// file (/opt/5gpn/etc/current-exit) and — through the config —
// binds the production listeners (:80/:443, QUIC UDP :443),
// which a non-root CI runner cannot do. The config must
// therefore carry loopback ephemeral listeners (HTTP, TLS and
// QUIC); DoT stays unset so DNS is skipped.
func runAllManager(t *testing.T, cfg config.Config) *manage.Manager {
	t.Helper()
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(dir, "rulesets")
	seedDomesticCache(t, cacheDir)
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	cfgPath := filepath.Join(confDir, "5gpn-go.json")
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	m, err := manage.Open(manage.Paths{
		Config:   cfgPath,
		ExitsDir: filepath.Join(dir, "exits"),
		Legacy: migrate.Paths{
			ConfDir:      confDir,
			ExitsDir:     filepath.Join(dir, "exits"),
			Rules:        filepath.Join(dir, "rules.conf"),
			WireGuardDir: filepath.Join(dir, "wg"),
		},
	})
	if err != nil {
		t.Fatalf("manage.Open: %v", err)
	}
	return m
}

// TestRunAllCleanShutdownReturnsNil is the end-to-end half of N7
// item 1: a gateway-only run stopped by cancelling its context (the
// SIGINT/SIGTERM path — runAll builds the same context from signals)
// must return nil, so main prints no "error: context canceled" and
// the process exits 0 instead of systemd recording the unit as
// Failed.
func TestRunAllCleanShutdownReturnsNil(t *testing.T) {
	cfg := config.Default()
	cfg.Gateway = config.GatewayConfig{HTTPListen: "127.0.0.1:0", TLSListen: "127.0.0.1:0"}
	cfg.QUIC.Listen = "127.0.0.1:0"
	m := runAllManager(t, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runAllContext(ctx, m) }()
	// Let the gateway bind before cancelling, so the test exercises
	// a running server stopping — not a startup failure.
	time.Sleep(500 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("runAllContext returned early: %v", err)
	default:
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runAllContext after cancel = %v, want nil (clean shutdown)", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runAllContext did not return after cancel")
	}
}

// TestRunAllDoesNotStartBotPoll pins the N3 single-poller fix: even
// with a Bot token configured, `run` (the gateway) must never start
// a Bot long-poll loop — run-bot under 5gpn-tgbot.service is the sole
// poller. Two pollers with one token make Telegram answer both with
// 409 Conflict. The poll entry is swapped for a stub that records
// any call; the gateway runs on loopback ephemeral ports until the
// test cancels it.
func TestRunAllDoesNotStartBotPoll(t *testing.T) {
	old := runBotPoll
	defer func() { runBotPoll = old }()
	var polled atomic.Bool
	runBotPoll = func(ctx context.Context, m *manage.Manager) error {
		polled.Store(true)
		return nil
	}

	cfg := config.Default()
	cfg.Gateway = config.GatewayConfig{HTTPListen: "127.0.0.1:0", TLSListen: "127.0.0.1:0"}
	cfg.QUIC.Listen = "127.0.0.1:0"
	cfg.Bot.Token = "123456:ABC-def"
	cfg.Bot.Admins = []int64{111}
	m := runAllManager(t, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- runAllContext(ctx, m) }()
	// Give a hypothetical in-process poller time to start: the old
	// code called runBotContext immediately at startup.
	time.Sleep(500 * time.Millisecond)
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("runAllContext = %v, want nil on clean shutdown", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("runAllContext did not return after cancel")
	}
	if polled.Load() {
		t.Error("runAll started the Bot poll loop with a token configured; only run-bot may poll (N3)")
	}
}

// TestRunBotIsSolePoller pins the other half of N3: `run-bot` still
// dispatches to the Bot poll entry (the sole poller), so removing the
// in-process poller from `run` cannot strand the Bot.
func TestRunBotIsSolePoller(t *testing.T) {
	old := runBotPoll
	defer func() { runBotPoll = old }()
	var polled atomic.Bool
	runBotPoll = func(ctx context.Context, m *manage.Manager) error {
		polled.Store(true)
		return nil
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "5gpn-go.json")
	cfg := config.Default()
	cfg.Bot.Token = "123456:ABC-def"
	cfg.Bot.Admins = []int64{111}
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	if err := run("run-bot", nil, path); err != nil {
		t.Fatalf("run(run-bot) = %v, want nil from the stubbed poller", err)
	}
	if !polled.Load() {
		t.Error("run-bot did not call the Bot poll entry; run-bot must remain the sole poller (N3)")
	}
}

func TestHookKindFromArgv0(t *testing.T) {
	cases := map[string]string{
		"/opt/5gpn/bin/5gpn-go":                                     "",
		"/etc/letsencrypt/renewal-hooks/pre/5gpn.sh":                "pre",
		"/etc/letsencrypt/renewal-hooks/post/5gpn.sh":               "post",
		"/etc/letsencrypt/renewal-hooks/deploy/99-reload-mosdns.sh": "deploy",
		"/usr/local/bin/5gpn-acme-auth-hook.sh":                     "auth",
		"/usr/local/bin/5gpn-acme-cleanup-hook.sh":                  "cleanup",
		"/etc/letsencrypt/renewal-hooks/other/5gpn.sh":              "",
	}
	for argv0, want := range cases {
		if got := hookKindFromArgv0(argv0); got != want {
			t.Errorf("hookKindFromArgv0(%q) = %q, want %q", argv0, got, want)
		}
	}
}

func TestRunCertHookAuthCleanup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CERTBOT_TOKEN", "tok-123_ABC")
	t.Setenv("CERTBOT_VALIDATION", "validation-value")
	if err := runCertHook([]string{"auth", dir}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "tok-123_ABC"))
	if err != nil || string(data) != "validation-value" {
		t.Fatalf("challenge file = %q, %v", data, err)
	}
	if err := runCertHook([]string{"cleanup", dir}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tok-123_ABC")); !os.IsNotExist(err) {
		t.Error("challenge file must be removed by cleanup")
	}
}

func TestRunCertHookUnknown(t *testing.T) {
	if err := runCertHook([]string{"bogus"}); err == nil {
		t.Error("unknown cert-hook must fail")
	}
	if err := runCertHook(nil); err == nil {
		t.Error("cert-hook without a kind must fail")
	}
}

func TestRunDisableTHPAndFwAllowDispatch(t *testing.T) {
	// disable-thp is best-effort on knobs that do not exist in
	// the sandbox: it must succeed anyway (the retired unit
	// ended every line with `|| true`).
	if err := run("disable-thp", nil, t.TempDir()); err != nil {
		t.Fatalf("disable-thp: %v", err)
	}
	if err := run("fw-allow", []string{"22"}, t.TempDir()); err == nil {
		t.Error("fw-allow needs exactly 2 arguments")
	}
	// With no firewall tooling in this environment the replay
	// fails closed — but it must fail as Go, not as a shell.
	if err := run("fw-allow", []string{"22", "172.22.0.0/16"}, t.TempDir()); err == nil {
		t.Log("fw-allow succeeded (a firewall backend is present in this environment)")
	}
}

// TestNotifyUpdateCompleteReopensPanel is the 1.2.7 → 1.2.8
// regression test: after a self-update the new Bot sent the
// update-complete notice with an empty screen, so the admin got a
// dead-end text message and had to type /menu to get the panel
// back. The notice must carry the main menu keyboard, and the
// marker must be consumed.
func TestNotifyUpdateCompleteReopensPanel(t *testing.T) {
	var bodies []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":1,"chat":{"id":1}}}`))
	}))
	defer ts.Close()
	client := bot.NewTelegramClient("test")
	client.BaseURL = ts.URL
	h := &bot.Handler{Client: client, Admins: map[int64]bool{123: true}, Sync: true}

	marker := filepath.Join(t.TempDir(), "update-notify.json")
	if err := os.WriteFile(marker, []byte(`{"version":"`+version.Version+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	notifyUpdateComplete(context.Background(), h, marker)
	if len(bodies) != 1 {
		t.Fatalf("sent %d messages, want 1", len(bodies))
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(bodies[0]), &body); err != nil {
		t.Fatal(err)
	}
	text, _ := body["text"].(string)
	if !strings.Contains(text, "已更新到 "+version.Version) {
		t.Errorf("notice text = %q, want it to name the new version", text)
	}
	markup, ok := body["reply_markup"].(map[string]any)
	if !ok {
		t.Fatalf("notice has no reply_markup (panel not reopened): %s", bodies[0])
	}
	kb, _ := json.Marshal(markup)
	if !strings.Contains(string(kb), "📊 状态") || !strings.Contains(string(kb), "act:status") {
		t.Errorf("notice keyboard = %s, want the main menu buttons", kb)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Error("marker was not consumed after the notice")
	}

	// No marker: no message at all.
	notifyUpdateComplete(context.Background(), h, filepath.Join(t.TempDir(), "absent.json"))
	if len(bodies) != 1 {
		t.Errorf("sent %d messages after the no-marker call, want still 1", len(bodies))
	}
}

func TestUpdatePanelRetryOnlyFailedAdmin(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "notice")
	if err := savePendingNotice(path, updateNotice{Version: "v" + version.Version, ChatID: 2, MessageID: 30}); err != nil {
		t.Fatal(err)
	}
	store := bot.NewStateStore(filepath.Join(dir, "state"), "")
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	if err := store.SetConsole(2, 29); err != nil {
		t.Fatal(err)
	}
	var one, two, deleted atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct {
			Chat int64 `json:"chat_id"`
			MID  int64 `json:"message_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&m)
		if strings.HasSuffix(r.URL.Path, "/sendMessage") {
			if m.Chat == 1 {
				one.Add(1)
			} else if two.Add(1) == 1 {
				fmt.Fprint(w, `{"ok":false,"error_code":403,"description":"blocked"}`)
				return
			}
		} else if strings.HasSuffix(r.URL.Path, "/deleteMessage") && m.Chat == 2 && (m.MID == 29 || m.MID == 30) {
			deleted.Add(1)
		}
		fmt.Fprint(w, `{"ok":true,"result":{"message_id":40}}`)
	}))
	defer ts.Close()
	client := bot.NewTelegramClient("test")
	client.BaseURL = ts.URL
	run := func() {
		if err := store.Load(); err != nil {
			t.Fatal(err)
		}
		notifyUpdateComplete(ctx, &bot.Handler{Client: client, Admins: map[int64]bool{1: true, 2: true}, Sync: true, State: store}, path)
	}
	run()
	if store.Console()[2] != 29 || deleted.Load() != 0 {
		t.Fatal("lost old panel on delivery failure")
	}
	run()
	if one.Load() != 1 || two.Load() != 2 || deleted.Load() != 2 || store.Console()[2] != 40 {
		t.Fatalf("delivery counts %d %d cleanup %d", one.Load(), two.Load(), deleted.Load())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("unexpected pending marker")
	}
}
