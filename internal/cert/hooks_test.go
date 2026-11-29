package cert

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// U1: certbot hooks are Go-binary invocations, not generated shell
// scripts. These tests pin the new shape: the ACME hooks are
// command strings, the deploy hook is a symlink to the Go binary,
// legacy .sh files are removed, and the Go hook logic (publish /
// remove / deploy-copy) behaves exactly like the retired scripts.

func TestHookCommandsAreGoBinary(t *testing.T) {
	m, _, _, _, _ := testManager(t)
	auth := m.Config.AuthHookCommand()
	cleanup := m.Config.CleanupHookCommand()
	if auth != filepath.Join(m.Config.GoBinary)+" cert-hook auth "+m.Config.ChallengeDir {
		t.Errorf("AuthHookCommand = %q", auth)
	}
	if cleanup != m.Config.GoBinary+" cert-hook cleanup "+m.Config.ChallengeDir {
		t.Errorf("CleanupHookCommand = %q", cleanup)
	}
	for _, cmd := range []string{auth, cleanup} {
		if strings.Contains(cmd, ".sh") || strings.Contains(cmd, "bash") || strings.Contains(cmd, "/bin/sh") {
			t.Errorf("hook command must not involve a shell script: %q", cmd)
		}
	}
}

func TestInstallACMEHooksRemovesLegacyScripts(t *testing.T) {
	m, _, _, _, _ := testManager(t)
	// Seed the legacy generated scripts an older install left.
	for _, p := range []string{m.Config.AuthHookPath, m.Config.CleanupHookPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/bash\necho legacy\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := InstallACMEHooks(m.Config); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{m.Config.AuthHookPath, m.Config.CleanupHookPath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("legacy hook script %s must be removed", p)
		}
	}
	// A second call is a no-op, not an error.
	if err := InstallACMEHooks(m.Config); err != nil {
		t.Errorf("second InstallACMEHooks: %v", err)
	}
}

func TestInstallRenewHookInstallsSymlink(t *testing.T) {
	m, _, _, _, root := testManager(t)
	// Seed a stale .sh deploy hook, as an older install left it.
	dir := filepath.Join(root, "etc/letsencrypt/renewal-hooks/deploy")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, DeployHookName)
	if err := os.WriteFile(stale, []byte("#!/bin/bash\nsystemctl restart 5gpn-go\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := InstallRenewHook(m.Config); err != nil {
		t.Fatal(err)
	}
	target, err := os.Readlink(stale)
	if err != nil {
		t.Fatalf("deploy hook is not a symlink: %v", err)
	}
	if target != m.Config.GoBinary {
		t.Errorf("deploy hook symlink target = %q, want Go binary %q", target, m.Config.GoBinary)
	}
	// A second call leaves the symlink untouched.
	if err := InstallRenewHook(m.Config); err != nil {
		t.Fatal(err)
	}
	if target2, err := os.Readlink(stale); err != nil || target2 != m.Config.GoBinary {
		t.Errorf("second InstallRenewHook changed the link: %q, %v", target2, err)
	}
}

func TestPublishAndRemoveChallenge(t *testing.T) {
	dir := t.TempDir()
	// Publish writes the validation verbatim, root-only modes.
	if err := PublishChallenge(dir, "abc-DEF_123", "validation-token"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "abc-DEF_123"))
	if err != nil || string(data) != "validation-token" {
		t.Fatalf("challenge file = %q, %v", data, err)
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Errorf("spool mode = %o, want 700", st.Mode().Perm())
	}
	if st, _ := os.Stat(filepath.Join(dir, "abc-DEF_123")); st.Mode().Perm() != 0o600 {
		t.Errorf("token file mode = %o, want 600", st.Mode().Perm())
	}
	// Cleanup removes it; a second cleanup is a no-op.
	if err := RemoveChallenge(dir, "abc-DEF_123"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "abc-DEF_123")); !os.IsNotExist(err) {
		t.Error("token file must be removed by cleanup")
	}
	if err := RemoveChallenge(dir, "abc-DEF_123"); err != nil {
		t.Errorf("second cleanup: %v", err)
	}
	// Empty token cleanup is a no-op (the shell's `[ -n ... ]`).
	if err := RemoveChallenge(dir, ""); err != nil {
		t.Errorf("empty-token cleanup: %v", err)
	}
}

func TestPublishChallengeRejectsBadTokens(t *testing.T) {
	dir := t.TempDir()
	for _, token := range []string{"", "../escape", "a/b", "a b", "a;b", "a$b", "tok\nx"} {
		if err := PublishChallenge(dir, token, "v"); err == nil {
			t.Errorf("PublishChallenge(%q) must fail", token)
		}
		if err := RemoveChallenge(dir, token); err == nil && token != "" {
			t.Errorf("RemoveChallenge(%q) must fail", token)
		}
	}
	if err := PublishChallenge(dir, "ok-token", ""); err == nil {
		t.Error("PublishChallenge with empty validation must fail")
	}
	if _, err := os.Stat(filepath.Join(dir, "escape")); !os.IsNotExist(err) {
		t.Error("bad token must never escape the spool directory")
	}
}

func TestRunRenewHook(t *testing.T) {
	ctx := context.Background()

	t.Run("domain file and live dir", func(t *testing.T) {
		m, _, svc, _, root := testManager(t)
		svc.active["5gpn-go"] = true
		if err := WriteDomainFile(m.Config.DomainFile(), "dns.example.com"); err != nil {
			t.Fatal(err)
		}
		writeLiveCerts(t, filepath.Join(root, "etc/letsencrypt/live/dns.example.com"))
		if err := m.RunRenewHook(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(root, "etc/mosdns/certs/fullchain.pem")); err != nil {
			t.Errorf("fullchain not copied: %v", err)
		}
		// P6: the deploy hook never restarts the gateway — the
		// DoT KeyPair hot-loads the copied certificate.
		if len(svc.restarts) != 0 {
			t.Errorf("restarts=%v, want none (KeyPair hot-loads the new certificate)", svc.restarts)
		}
	})

	t.Run("5gpn-go inactive means no restart", func(t *testing.T) {
		m, _, svc, _, root := testManager(t)
		if err := WriteDomainFile(m.Config.DomainFile(), "dns.example.com"); err != nil {
			t.Fatal(err)
		}
		writeLiveCerts(t, filepath.Join(root, "etc/letsencrypt/live/dns.example.com"))
		if err := m.RunRenewHook(ctx); err != nil {
			t.Fatal(err)
		}
		if len(svc.restarts) != 0 {
			t.Errorf("restarts=%v, want none", svc.restarts)
		}
	})

	t.Run("fallback to first live subdirectory", func(t *testing.T) {
		m, _, _, _, root := testManager(t)
		writeLiveCerts(t, filepath.Join(root, "etc/letsencrypt/live/other.example.com"))
		if err := m.RunRenewHook(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(root, "etc/mosdns/certs/privkey.pem")); err != nil {
			t.Errorf("privkey not copied via fallback: %v", err)
		}
	})

	t.Run("no live directory", func(t *testing.T) {
		m, _, _, _, _ := testManager(t)
		err := m.RunRenewHook(ctx)
		if err == nil || !strings.Contains(err.Error(), "No certificate live directory found") {
			t.Errorf("err = %v, want live-directory error", err)
		}
	})

	t.Run("mosdns domain file fallback", func(t *testing.T) {
		m, _, _, _, root := testManager(t)
		if err := WriteDomainFile(m.Config.MosdnsDomainFile, "dns.example.com"); err != nil {
			t.Fatal(err)
		}
		writeLiveCerts(t, filepath.Join(root, "etc/letsencrypt/live/dns.example.com"))
		if err := m.RunRenewHook(ctx); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("copy failure propagates", func(t *testing.T) {
		m, _, _, _, root := testManager(t)
		if err := WriteDomainFile(m.Config.DomainFile(), "dns.example.com"); err != nil {
			t.Fatal(err)
		}
		// Live dir exists but privkey.pem is missing.
		dir := filepath.Join(root, "etc/letsencrypt/live/dns.example.com")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := m.RunRenewHook(ctx); err == nil {
			t.Error("expected an error when privkey.pem is missing")
		}
	})
}
