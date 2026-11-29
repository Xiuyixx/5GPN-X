package cert

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeRenewalConf(t *testing.T, m *Manager, content string) {
	t.Helper()
	path := m.Config.RenewalConfPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestRenewalAuthenticator pins the renewal-config reading (N4):
// the [renewalparams] authenticator is what `certbot renew` (the
// timer) will use, so it is the ground truth for the renewal path.
func TestRenewalAuthenticator(t *testing.T) {
	m, _, _, _, _ := testManager(t)
	if _, err := m.RenewalAuthenticator(); err == nil {
		t.Error("missing renewal conf should report an error (unknown authenticator)")
	}
	writeRenewalConf(t, m, `# comment
[renewalparams]
account = deadbeef
authenticator = standalone
manual_public_ip_logging_ok = True
server = https://acme-v02.api.letsencrypt.org/directory
`)
	if got, err := m.RenewalAuthenticator(); err != nil || got != "standalone" {
		t.Errorf("RenewalAuthenticator = %q, %v, want standalone", got, err)
	}
	writeRenewalConf(t, m, "[renewalparams]\nauthenticator = manual\nmanual_auth_hook = /usr/local/bin/5gpn-acme-auth-hook.sh\nmanual_cleanup_hook = /usr/local/bin/5gpn-acme-cleanup-hook.sh\npref_challs = http-01,\n")
	if got, err := m.RenewalAuthenticator(); err != nil || got != "manual" {
		t.Errorf("RenewalAuthenticator = %q, %v, want manual", got, err)
	}
	writeRenewalConf(t, m, "[renewalparams]\nserver = https://example.invalid\n")
	if got, err := m.RenewalAuthenticator(); err != nil || got != "" {
		t.Errorf("RenewalAuthenticator = %q, %v, want empty (no authenticator line)", got, err)
	}
}

// TestRepairRenewalConfigStandalone is the N4 regression, P6 form:
// a lineage whose stored authenticator is standalone is healed by
// rewriting the renewal config to webroot — no re-issuance (no
// Let's Encrypt rate-limit slot spent), no certbot run at all, no
// restart. The timer renewal then answers through the Gateway.
func TestRepairRenewalConfigStandalone(t *testing.T) {
	ctx := context.Background()
	m, exec, svc, _, root := testManager(t)
	svc.active["5gpn-go"] = true
	m.PublicIPDetector = func(context.Context, Executor) (string, error) { return "203.0.113.7", nil }
	writeLiveCerts(t, filepath.Join(root, "etc/letsencrypt/live/dns.example.com"))
	if err := WriteDomainFile(m.Config.DomainFile(), "dns.example.com"); err != nil {
		t.Fatal(err)
	}
	writeRenewalConf(t, m, "[renewalparams]\nauthenticator = standalone\n")
	exec.runFunc = standardRunFunc("", nil)

	repaired, err := m.RepairRenewalConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !repaired {
		t.Fatal("standalone renewal config should be repaired")
	}
	for _, c := range exec.argvList() {
		if strings.HasPrefix(c, "certbot ") {
			t.Errorf("repair must not run certbot (webroot rewrite, no re-issuance): %q", c)
		}
	}
	if len(svc.restarts) != 0 {
		t.Errorf("restarts=%v, want none (rewrite needs no restart)", svc.restarts)
	}
	b, _ := os.ReadFile(m.Config.RenewalConfPath())
	if !strings.Contains(string(b), "authenticator = webroot") {
		t.Fatalf("renewal config not rewritten to webroot:\n%s", b)
	}
	if bk, _ := os.ReadFile(m.Config.RenewalConfPath() + StandaloneBackupSuffix); !strings.Contains(string(bk), "authenticator = standalone") {
		t.Fatalf("original config not backed up:\n%s", bk)
	}
}

// TestRepairRenewalConfigNoop covers the cases where there is
// nothing to repair: a manual authenticator, and a missing renewal
// config. Neither may trigger a re-issuance.
func TestRepairRenewalConfigNoop(t *testing.T) {
	ctx := context.Background()
	m, exec, _, _, _ := testManager(t)
	writeRenewalConf(t, m, "[renewalparams]\nauthenticator = manual\n")
	exec.runFunc = standardRunFunc("", nil)
	if repaired, err := m.RepairRenewalConfig(ctx); err != nil || repaired {
		t.Errorf("manual authenticator: repaired=%v err=%v, want no repair", repaired, err)
	}
	for _, c := range exec.argvList() {
		if strings.HasPrefix(c, "certbot ") {
			t.Errorf("no repair expected, but certbot ran: %q", c)
		}
	}

	m2, exec2, _, _, _ := testManager(t)
	exec2.runFunc = standardRunFunc("", nil)
	if repaired, err := m2.RepairRenewalConfig(ctx); err != nil || repaired {
		t.Errorf("missing renewal conf: repaired=%v err=%v, want no repair", repaired, err)
	}
}

// TestInstallRepairsStandaloneRenewalConfig: Install with existing
// certs but a stored standalone authenticator rewrites the renewal
// config to webroot instead of just skipping issuance — and runs no
// certbot at all (P6: the repair is a config rewrite, not a
// re-issuance).
func TestInstallRepairsStandaloneRenewalConfig(t *testing.T) {
	ctx := context.Background()
	m, exec, svc, _, root := testManager(t)
	svc.active["5gpn-go"] = true
	m.PublicIPDetector = func(context.Context, Executor) (string, error) { return "203.0.113.7", nil }
	writeLiveCerts(t, filepath.Join(root, "etc/letsencrypt/live/dns.example.com"))
	if err := WriteDomainFile(m.Config.DomainFile(), "dns.example.com"); err != nil {
		t.Fatal(err)
	}
	writeRenewalConf(t, m, "[renewalparams]\nauthenticator = standalone\n")
	exec.runFunc = standardRunFunc("", nil)

	if err := m.Install(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range exec.argvList() {
		if strings.HasPrefix(c, "certbot ") {
			t.Errorf("Install repair must not run certbot: %q", c)
		}
	}
	b, _ := os.ReadFile(m.Config.RenewalConfPath())
	if !strings.Contains(string(b), "authenticator = webroot") {
		t.Fatalf("Install did not rewrite the standalone renewal config to webroot:\n%s", b)
	}
}

// TestCopyCertificatesCaseInsensitiveLiveDir pins defect 2: the
// live directory certbot created under the lowercased domain must
// be found even when the configured domain arrived in mixed case,
// and a genuinely missing live directory must fail — never print
// "证书已就绪" after copying nothing.
func TestCopyCertificatesCaseInsensitiveLiveDir(t *testing.T) {
	m, _, _, _, root := testManager(t)
	// On-disk directory keeps the case certbot would never use;
	// the configured domain arrives in mixed case.
	writeLiveCerts(t, filepath.Join(root, "etc/letsencrypt/live/DNS.EXAMPLE.COM"))
	m.Config.Domain = "DNS.Example.COM"
	if ok, err := m.copyCertificates(m.Config.LiveDir()); err != nil || !ok {
		t.Fatalf("copyCertificates(mixed-case) = %v, %v, want copied", ok, err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/mosdns/certs/fullchain.pem")); err != nil {
		t.Errorf("fullchain not copied: %v", err)
	}

	if _, err := m.copyCertificates(filepath.Join(root, "etc/letsencrypt/live/no-such.example.com")); err == nil {
		t.Error("copyCertificates on a missing live directory should fail, not silently skip")
	}
}

// TestConfigNormalizesDomain pins the defect-2 root cause: a
// mixed-case domain is lowercased wherever the cert config derives
// a path from it, so LiveDir always names the directory certbot
// actually created.
func TestConfigNormalizesDomain(t *testing.T) {
	cfg := Config{Domain: "X17.US.KG"}.withDefaults()
	if cfg.Domain != "x17.us.kg" {
		t.Errorf("domain = %q, want x17.us.kg", cfg.Domain)
	}
	if got := cfg.LiveDir(); got != "/etc/letsencrypt/live/x17.us.kg" {
		t.Errorf("LiveDir = %q", got)
	}
	if got := cfg.RenewalConfPath(); got != "/etc/letsencrypt/renewal/x17.us.kg.conf" {
		t.Errorf("RenewalConfPath = %q", got)
	}
}
