package cert

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestIsValidDomain(t *testing.T) {
	valid := []string{
		"dns.example.com",
		"a.b",
		"EXAMPLE.COM",
		"a-b.example-domain.com",
		"a_b.example.com",
		"xn--nxasmq6b.example.com",
		"1.2.3.4.example.com",
	}
	for _, d := range valid {
		if !IsValidDomain(d) {
			t.Errorf("IsValidDomain(%q) = false, want true", d)
		}
	}
	invalid := []string{
		"",
		"example",
		"example.",
		".example.com",
		"-bad.example.com",
		"bad-.example.com",
		"example..com",
		"exa mple.com",
		"example.com-",
		"example.com/",
		"_bad.example.com",
		"bad_.example.com",
		"a.-b.com",
	}
	for _, d := range invalid {
		if IsValidDomain(d) {
			t.Errorf("IsValidDomain(%q) = true, want false", d)
		}
	}
}

func TestNormalizeAndCleanDomainInput(t *testing.T) {
	if got := NormalizeDomain("DNS.Example.COM"); got != "dns.example.com" {
		t.Errorf("NormalizeDomain = %q", got)
	}
	cases := map[string]string{
		"  dns.example.com  ":      "dns.example.com",
		"http://dns.example.com":   "dns.example.com",
		"https://dns.example.com/": "dns.example.com",
		"https://DNS.Example.COM":  "DNS.Example.COM",
		"dns.example.com/":         "dns.example.com",
		"dns.example.com":          "dns.example.com",
	}
	for in, want := range cases {
		if got := CleanDomainInput(in); got != want {
			t.Errorf("CleanDomainInput(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPromptDomain(t *testing.T) {
	ctx := context.Background()
	var out strings.Builder
	got, err := PromptDomain(ctx, strings.NewReader("not a domain\nhttps://DNS.Example.COM/\n"), &out)
	if err != nil {
		t.Fatal(err)
	}
	if got != "dns.example.com" {
		t.Errorf("PromptDomain = %q, want dns.example.com", got)
	}
	if !strings.Contains(out.String(), "无效域名") {
		t.Errorf("prompt output missing invalid-domain warning: %q", out.String())
	}
	if _, err := PromptDomain(ctx, strings.NewReader(""), &out); !errors.Is(err, io.EOF) {
		t.Errorf("PromptDomain on EOF err = %v, want EOF", err)
	}
}

func TestDomainFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".domain")
	if err := WriteDomainFile(path, "DNS.Example.COM"); err != nil {
		t.Fatal(err)
	}
	got, err := ReadDomainFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != "dns.example.com" {
		t.Errorf("ReadDomainFile = %q, want dns.example.com", got)
	}
	if _, err := ReadDomainFile(filepath.Join(dir, "missing")); err == nil {
		t.Error("ReadDomainFile on missing file should fail")
	}
}

func TestCertbotArgs(t *testing.T) {
	authHook := "/usr/local/bin/5gpn-acme-auth-hook.sh"
	cleanupHook := "/usr/local/bin/5gpn-acme-cleanup-hook.sh"
	wantGatewayIssue := []string{
		"certonly", "--manual", "--preferred-challenges", "http",
		"--manual-auth-hook", authHook, "--manual-cleanup-hook", cleanupHook,
		"-d", "dns.example.com",
		"--agree-tos", "-n", "--keep-until-expiring", "-m", "admin@dns.example.com",
	}
	if got := CertbotGatewayIssueArgs("dns.example.com", "admin@dns.example.com", authHook, cleanupHook); !reflect.DeepEqual(got, wantGatewayIssue) {
		t.Errorf("CertbotGatewayIssueArgs = %v, want %v", got, wantGatewayIssue)
	}
	// There is no standalone issuance form anymore (N4): every
	// certbot argv must be the Gateway manual form, so a timer
	// renewal can never inherit `authenticator = standalone`.
	wantRenew := []string{
		"certonly", "--manual", "--preferred-challenges", "http",
		"--manual-auth-hook", authHook, "--manual-cleanup-hook", cleanupHook,
		"-d", "dns.example.com", "--force-renewal",
		"--agree-tos", "-n", "-m", "ops@example.com",
	}
	if got := CertbotRenewArgs("dns.example.com", "ops@example.com", authHook, cleanupHook, true); !reflect.DeepEqual(got, wantRenew) {
		t.Errorf("CertbotRenewArgs(existing) = %v, want %v", got, wantRenew)
	}
	wantFresh := []string{
		"certonly", "--manual", "--preferred-challenges", "http",
		"--manual-auth-hook", authHook, "--manual-cleanup-hook", cleanupHook,
		"-d", "dns.example.com",
		"--agree-tos", "-n", "-m", "ops@example.com",
	}
	if got := CertbotRenewArgs("dns.example.com", "ops@example.com", authHook, cleanupHook, false); !reflect.DeepEqual(got, wantFresh) {
		t.Errorf("CertbotRenewArgs(fresh) = %v, want %v", got, wantFresh)
	}
	// Extra SANs go on the same lineage right after the primary
	// domain, so the exact set of identifiers differs from the
	// primary alone (the Let's Encrypt rate-limit escape hatch).
	wantExtraIssue := []string{
		"certonly", "--manual", "--preferred-challenges", "http",
		"--manual-auth-hook", authHook, "--manual-cleanup-hook", cleanupHook,
		"-d", "dns.example.com", "-d", "kfc.dns.example.com",
		"--agree-tos", "-n", "--keep-until-expiring", "-m", "admin@dns.example.com",
	}
	if got := CertbotGatewayIssueArgs("dns.example.com", "admin@dns.example.com", authHook, cleanupHook, "kfc.dns.example.com"); !reflect.DeepEqual(got, wantExtraIssue) {
		t.Errorf("CertbotGatewayIssueArgs(extra) = %v, want %v", got, wantExtraIssue)
	}
	wantExtraRenew := []string{
		"certonly", "--manual", "--preferred-challenges", "http",
		"--manual-auth-hook", authHook, "--manual-cleanup-hook", cleanupHook,
		"-d", "dns.example.com", "-d", "kfc.dns.example.com", "--force-renewal",
		"--agree-tos", "-n", "-m", "ops@example.com",
	}
	if got := CertbotRenewArgs("dns.example.com", "ops@example.com", authHook, cleanupHook, true, "kfc.dns.example.com"); !reflect.DeepEqual(got, wantExtraRenew) {
		t.Errorf("CertbotRenewArgs(extra) = %v, want %v", got, wantExtraRenew)
	}
	for _, args := range [][]string{wantGatewayIssue, wantRenew, wantFresh} {
		for _, a := range args {
			if a == "--standalone" || a == "--pre-hook" || a == "--post-hook" {
				t.Errorf("gateway argv %v must not contain %q", args, a)
			}
		}
	}
}

func TestConfigDefaults(t *testing.T) {
	cfg := Config{Domain: "dns.example.com"}.withDefaults()
	if cfg.ConfDir != DefaultConfDir || cfg.LiveBaseDir != DefaultLiveBaseDir ||
		cfg.MosdnsCertDir != DefaultMosdnsCertDir || cfg.RenewalHooksDir != DefaultRenewalHooksDir ||
		cfg.AuthHookPath != AuthHookPath || cfg.CleanupHookPath != CleanupHookPath ||
		cfg.GoBinary != DefaultGoBinary || cfg.RenewStatePath != DefaultRenewStatePath ||
		cfg.ChallengeDir != DefaultChallengeDir ||
		cfg.CertbotBinary != DefaultCertbotBinary || cfg.MosdnsDomainFile != DefaultMosdnsDomainFile ||
		cfg.WebrootDir != DefaultWebrootDir || cfg.StateDir != DefaultStateDir {
		t.Errorf("defaults not applied: %+v", cfg)
	}
	if got := cfg.EmailOrDefault(); got != "admin@dns.example.com" {
		t.Errorf("EmailOrDefault = %q", got)
	}
	if got := (Config{Domain: "dns.example.com", Email: "ops@example.com"}).EmailOrDefault(); got != "ops@example.com" {
		t.Errorf("EmailOrDefault = %q", got)
	}
	if got := cfg.LiveDir(); got != "/etc/letsencrypt/live/dns.example.com" {
		t.Errorf("LiveDir = %q", got)
	}
	if got := cfg.DomainFile(); got != "/opt/5gpn/etc/.domain" {
		t.Errorf("DomainFile = %q", got)
	}
}

// writeLiveCerts creates a fake live directory with non-empty pem files.
func writeLiveCerts(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fullchain.pem", "privkey.pem"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("fake-"+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInstallSkipsCertbotWhenCertsExist(t *testing.T) {
	ctx := context.Background()
	m, exec, _, _, root := testManager(t)
	liveDir := filepath.Join(root, "etc/letsencrypt/live/dns.example.com")
	writeLiveCerts(t, liveDir)

	if err := m.Install(ctx); err != nil {
		t.Fatal(err)
	}
	for _, got := range exec.argvList() {
		if strings.HasPrefix(got, "certbot ") {
			t.Errorf("certbot should not run when certs exist, got call %q", got)
		}
	}
	for _, name := range []string{"fullchain.pem", "privkey.pem"} {
		data, err := os.ReadFile(filepath.Join(root, "etc/mosdns/certs", name))
		if err != nil {
			t.Fatalf("copied cert %s missing: %v", name, err)
		}
		if string(data) != "fake-"+name {
			t.Errorf("copied %s = %q", name, data)
		}
		info, err := os.Stat(filepath.Join(root, "etc/mosdns/certs", name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 600", name, info.Mode().Perm())
		}
	}
	// Deploy hook installed as a symlink to the Go binary (U1).
	hookPath := filepath.Join(root, "etc/letsencrypt/renewal-hooks/deploy/99-reload-mosdns.sh")
	target, err := os.Readlink(hookPath)
	if err != nil {
		t.Errorf("deploy hook missing: %v", err)
	} else if target != m.Config.GoBinary {
		t.Errorf("deploy hook target = %q, want Go binary %q", target, m.Config.GoBinary)
	}
}

func TestInstallRunsCertbotWhenCertsAbsent(t *testing.T) {
	ctx := context.Background()
	m, exec, svc, _, root := testManager(t)
	svc.active["wa-shim"] = true
	svc.active["sniproxy"] = true
	// The temporary challenge responder binds a loopback ephemeral
	// port in tests (production binds :80).
	m.tempChallengeAddr = "127.0.0.1:0"
	liveDir := filepath.Join(root, "etc/letsencrypt/live/dns.example.com")
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "certbot" {
			// A real certbot run creates the lineage; the fake
			// must too, or the fail-closed copy below errors.
			writeLiveCerts(t, liveDir)
			return "Congratulations! Certificate saved.", nil
		}
		return standardRunFunc("", nil)(name, args...)
	}

	if err := m.Install(ctx); err != nil {
		t.Fatal(err)
	}
	// The Gateway is not running yet on a fresh install, so the
	// temporary challenge responder answers :80 while certbot
	// still runs the Gateway manual form — never standalone, so
	// the renewal config certbot persists is the Gateway path.
	want := CertbotGatewayIssueArgs("dns.example.com", "admin@dns.example.com", m.Config.AuthHookCommand(), m.Config.CleanupHookCommand())
	if !exec.called("certbot", want...) {
		t.Errorf("certbot not called with gateway issue args; calls: %v", exec.argvList())
	}
	for _, c := range exec.argvList() {
		if strings.Contains(c, "--standalone") {
			t.Errorf("fresh-install issuance must never use standalone: %v", exec.argvList())
		}
	}
	// Nothing is ever stopped for a certificate run, even with the
	// retired services marked active.
	if len(svc.stops) != 0 || len(svc.starts) != 0 {
		t.Errorf("stops=%v starts=%v, want no service touched", svc.stops, svc.starts)
	}
	// The temporary TCP/80 firewall rule is still opened for the
	// run and removed afterwards.
	if _, ok := exec.calledPrefix("nft", "insert", "rule", "inet", "filter", "input", "tcp", "dport", "80"); !ok {
		t.Errorf("TCP/80 was not opened around certbot; calls: %v", exec.argvList())
	}
	// The ACME manual hooks are Go-binary commands now (U1): no
	// .sh hook files may be installed for later renewals, and any
	// legacy ones are removed by Install.
	for _, p := range []string{m.Config.AuthHookPath, m.Config.CleanupHookPath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("legacy ACME hook script %s must not exist after Install", p)
		}
	}
	if got := m.Config.AuthHookCommand(); !strings.Contains(got, " cert-hook auth ") || strings.Contains(got, ".sh") {
		t.Errorf("AuthHookCommand = %q, want a Go-binary cert-hook command", got)
	}
	if m.LastCertbotOutput != "Congratulations! Certificate saved." {
		t.Errorf("LastCertbotOutput = %q", m.LastCertbotOutput)
	}
}

// TestInstallUsesGatewayChallengeWhenGatewayActive covers live
// re-issuance: with the Gateway up, issuance must go through the
// Gateway's http-01 path, never standalone (the Gateway owns :80).
func TestInstallUsesGatewayChallengeWhenGatewayActive(t *testing.T) {
	ctx := context.Background()
	m, exec, svc, _, root := testManager(t)
	svc.active["5gpn-go"] = true
	svc.active["wa-shim"] = true
	svc.active["sniproxy"] = true
	liveDir := filepath.Join(root, "etc/letsencrypt/live/dns.example.com")
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "certbot" {
			writeLiveCerts(t, liveDir)
			return "", nil
		}
		return standardRunFunc("", nil)(name, args...)
	}

	if err := m.Install(ctx); err != nil {
		t.Fatal(err)
	}
	want := CertbotGatewayIssueArgs("dns.example.com", "admin@dns.example.com", m.Config.AuthHookCommand(), m.Config.CleanupHookCommand())
	if !exec.called("certbot", want...) {
		t.Errorf("certbot not called with gateway issue args; calls: %v", exec.argvList())
	}
	if len(svc.stops) != 0 {
		t.Errorf("stops=%v, want no service stopped", svc.stops)
	}
}

func TestInstallCertbotFailureReportsAndRestores(t *testing.T) {
	ctx := context.Background()
	m, exec, svc, log, _ := testManager(t)
	// The temporary ACME responder listens on :80 in production;
	// a non-root runner cannot bind it, so Install would fail
	// before certbot ever runs (and no cleanup/diagnostics would
	// be exercised). Loopback ephemeral, like the other cert
	// tests that start the responder.
	m.tempChallengeAddr = "127.0.0.1:0"
	svc.active["wa-shim"] = true
	svc.active["sniproxy"] = true
	exec.runFunc = standardRunFunc("AttributeError: something broke\nline2", errors.New("exit status 1"))

	err := m.Install(ctx)
	if err == nil {
		t.Fatal("Install should fail when certbot fails")
	}
	// No service is touched even when certbot fails.
	if len(svc.stops) != 0 || len(svc.starts) != 0 {
		t.Errorf("stops=%v starts=%v, want no service touched after failure", svc.stops, svc.starts)
	}
	// The temporary TCP/80 rule is still removed after the failure.
	if _, ok := exec.calledPrefix("nft", "--handle", "list", "chain", "inet", "filter", "input"); !ok {
		t.Errorf("TCP/80 cleanup did not run after failure; calls: %v", exec.argvList())
	}
	joined := strings.Join(log.all(), "\n")
	if !strings.Contains(joined, "AttributeError") || !strings.Contains(joined, "证书申请失败") {
		t.Errorf("failure diagnostics missing; logs: %v", log.all())
	}
	if !strings.Contains(joined, "速率限制") {
		t.Errorf("failure checklist missing rate-limit line; logs: %v", log.all())
	}
}

func TestForceRenewUsesForceRenewalWhenLiveDirExists(t *testing.T) {
	ctx := context.Background()
	m, exec, svc, _, root := testManager(t)
	svc.active["5gpn-go"] = true
	// Retired services must be left alone even when marked active.
	svc.active["wa-shim"] = true
	svc.active["sniproxy"] = true
	m.PublicIPDetector = func(context.Context, Executor) (string, error) { return "203.0.113.7", nil }
	writeLiveCerts(t, filepath.Join(root, "etc/letsencrypt/live/dns.example.com"))
	if err := WriteDomainFile(m.Config.DomainFile(), "dns.example.com"); err != nil {
		t.Fatal(err)
	}
	exec.runFunc = standardRunFunc("", nil)

	if err := m.ForceRenew(ctx); err != nil {
		t.Fatal(err)
	}
	if !exec.called("certbot", CertbotRenewArgs("dns.example.com", "admin@dns.example.com", m.Config.AuthHookCommand(), m.Config.CleanupHookCommand(), true)...) {
		t.Errorf("certbot not called with --force-renewal; calls: %v", exec.argvList())
	}
	if len(svc.stops) != 0 {
		t.Errorf("stops=%v, want no service stopped for renewal", svc.stops)
	}
	// P6: no restart after renewal — the DoT KeyPair hot-loads the
	// new certificate within 30 seconds.
	if len(svc.restarts) != 0 {
		t.Errorf("restarts=%v, want none (KeyPair hot-loads the new certificate)", svc.restarts)
	}
}

// TestForceRenewNeverStopsServicesOrBindsStandalone is the regression
// test for the renewal verdict: --renew-cert must go through the
// Gateway's ACME http-01 path, never stop a service and never let
// certbot bind :80.
func TestForceRenewNeverStopsServicesOrBindsStandalone(t *testing.T) {
	ctx := context.Background()
	m, exec, svc, _, root := testManager(t)
	svc.active["5gpn-go"] = true
	svc.active["wa-shim"] = true
	svc.active["sniproxy"] = true
	m.PublicIPDetector = func(context.Context, Executor) (string, error) { return "203.0.113.7", nil }
	writeLiveCerts(t, filepath.Join(root, "etc/letsencrypt/live/dns.example.com"))
	if err := WriteDomainFile(m.Config.DomainFile(), "dns.example.com"); err != nil {
		t.Fatal(err)
	}
	exec.runFunc = standardRunFunc("", nil)

	if err := m.ForceRenew(ctx); err != nil {
		t.Fatal(err)
	}
	if len(svc.stops) != 0 {
		t.Fatalf("renewal stopped services: %v", svc.stops)
	}
	var certbotArgs []string
	for _, c := range exec.argvList() {
		if strings.HasPrefix(c, "certbot ") {
			certbotArgs = strings.Fields(c)
		}
	}
	if len(certbotArgs) == 0 {
		t.Fatal("certbot was not called")
	}
	for _, bad := range []string{"--standalone", "--pre-hook", "--post-hook"} {
		for _, a := range certbotArgs {
			if a == bad {
				t.Errorf("renewal argv contains %q (gateway renewal must not bind :80 or stop services): %v", bad, certbotArgs)
			}
		}
	}
	// The hook commands are multi-word strings; compare against
	// the joined argv, not single fields.
	joined := strings.Join(certbotArgs, " ")
	for _, want := range []string{"--manual", "--preferred-challenges", "http", "--manual-auth-hook", m.Config.AuthHookCommand(), "--manual-cleanup-hook", m.Config.CleanupHookCommand()} {
		if !strings.Contains(joined, want) {
			t.Errorf("renewal argv missing %q: %v", want, certbotArgs)
		}
	}
	// P6: no restart after renewal — the DoT KeyPair hot-loads the
	// new certificate within 30 seconds.
	if len(svc.restarts) != 0 {
		t.Errorf("restarts=%v, want none (KeyPair hot-loads the new certificate)", svc.restarts)
	}
}

func TestForceRenewWithoutLiveDirIssuesFreshCert(t *testing.T) {
	ctx := context.Background()
	m, exec, svc, _, _ := testManager(t)
	m.PublicIPDetector = func(context.Context, Executor) (string, error) { return "203.0.113.7", nil }
	exec.runFunc = standardRunFunc("", nil)

	if err := m.ForceRenew(ctx); err != nil {
		t.Fatal(err)
	}
	if !exec.called("certbot", CertbotRenewArgs("dns.example.com", "admin@dns.example.com", m.Config.AuthHookCommand(), m.Config.CleanupHookCommand(), false)...) {
		t.Errorf("certbot not called without --force-renewal; calls: %v", exec.argvList())
	}
	// The gateway was inactive, so ForceRenew starts it first (it
	// must be up to answer the challenge). It is NOT restarted
	// afterwards: the DoT KeyPair hot-loads the new certificate
	// (P6).
	if len(svc.starts) != 1 || svc.starts[0] != "5gpn-go" {
		t.Errorf("starts=%v, want 5gpn-go started", svc.starts)
	}
	if len(svc.restarts) != 0 {
		t.Errorf("restarts=%v, want none after renewal (KeyPair hot-loads the new certificate)", svc.restarts)
	}
}

func TestForceRenewErrors(t *testing.T) {
	ctx := context.Background()

	t.Run("no domain", func(t *testing.T) {
		m, _, _, _, _ := testManager(t)
		m.Config.Domain = ""
		m.PublicIPDetector = func(context.Context, Executor) (string, error) { return "203.0.113.7", nil }
		if err := m.ForceRenew(ctx); err == nil || !strings.Contains(err.Error(), "No domain found") {
			t.Errorf("err = %v, want No domain found", err)
		}
	})

	t.Run("certbot missing", func(t *testing.T) {
		m, exec, _, _, _ := testManager(t)
		delete(exec.lookPaths, "certbot")
		m.PublicIPDetector = func(context.Context, Executor) (string, error) { return "203.0.113.7", nil }
		if err := m.ForceRenew(ctx); err == nil || !strings.Contains(err.Error(), "certbot 不存在") {
			t.Errorf("err = %v, want certbot missing error", err)
		}
	})

	t.Run("certbot failure", func(t *testing.T) {
		m, exec, _, log, _ := testManager(t)
		m.PublicIPDetector = func(context.Context, Executor) (string, error) { return "203.0.113.7", nil }
		exec.runFunc = standardRunFunc("", errors.New("exit status 1"))
		if err := m.ForceRenew(ctx); err == nil {
			t.Fatal("ForceRenew should fail when certbot fails")
		}
		if !strings.Contains(strings.Join(log.all(), "\n"), "certbot 没有输出") {
			t.Errorf("expected no-output hint; logs: %v", log.all())
		}
	})
}

func TestValidateDomainDNS(t *testing.T) {
	ctx := context.Background()

	t.Run("match", func(t *testing.T) {
		m, _, _, log, _ := testManager(t)
		m.Resolver = fakeResolver{ips: []net.IP{net.ParseIP("203.0.113.7")}}
		if err := m.ValidateDomainDNS(ctx); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(log.oks, "\n"), "dns.example.com -> 203.0.113.7") {
			t.Errorf("oks = %v", log.oks)
		}
	})

	t.Run("mismatch with confirm", func(t *testing.T) {
		m, _, _, _, _ := testManager(t)
		m.Resolver = fakeResolver{ips: []net.IP{net.ParseIP("198.51.100.1")}}
		m.ConfirmContinue = func(context.Context) (bool, error) { return true, nil }
		if err := m.ValidateDomainDNS(ctx); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("mismatch without confirm declines", func(t *testing.T) {
		m, _, _, _, _ := testManager(t)
		m.Resolver = fakeResolver{ips: []net.IP{net.ParseIP("198.51.100.1")}}
		if err := m.ValidateDomainDNS(ctx); !errors.Is(err, errDomainCheckAborted) {
			t.Errorf("err = %v, want aborted", err)
		}
	})

	t.Run("mismatch with decline", func(t *testing.T) {
		m, _, _, _, _ := testManager(t)
		m.Resolver = fakeResolver{ips: []net.IP{net.ParseIP("198.51.100.1")}}
		m.ConfirmContinue = func(context.Context) (bool, error) { return false, nil }
		if err := m.ValidateDomainDNS(ctx); !errors.Is(err, errDomainCheckAborted) {
			t.Errorf("err = %v, want aborted", err)
		}
	})

	t.Run("unresolvable", func(t *testing.T) {
		m, _, _, _, _ := testManager(t)
		m.Resolver = fakeResolver{ips: nil}
		if err := m.ValidateDomainDNS(ctx); err == nil || !strings.Contains(err.Error(), "无法解析") {
			t.Errorf("err = %v, want unresolvable error", err)
		}
	})
}
