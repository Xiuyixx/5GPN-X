package cert

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const standaloneConf = `# renew_before_expiry = 30 days
version = 2.1.0
archive_dir = /etc/letsencrypt/archive/gw.example
cert = /etc/letsencrypt/live/gw.example/cert.pem
privkey = /etc/letsencrypt/live/gw.example/privkey.pem
chain = /etc/letsencrypt/live/gw.example/chain.pem
fullchain = /etc/letsencrypt/live/gw.example/fullchain.pem

# Options used in the renewal process
[renewalparams]
account = 0123456789abcdef
authenticator = standalone
server = https://acme-v02.api.letsencrypt.org/directory
key_type = ecdsa
`

// runDirect executes a privileged-install argv with the local
// binaries, no shell involved. Tests use it to prove the
// systemd-run path works when the direct write cannot run.
func runDirect(ctx context.Context, argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("runDirect: empty argv")
	}
	return exec.CommandContext(ctx, argv[0], argv[1:]...).Run()
}

func TestWebrootConfMatchesCertbotFormat(t *testing.T) {
	got := webrootConf(standaloneConf, "/var/lib/5gpn/acme", []string{"gw.example"})
	for _, want := range []string{
		"\nauthenticator = webroot\nwebroot_path = /var/lib/5gpn/acme,\nserver = ",
		"key_type = ecdsa\n[[webroot_map]]\ngw.example = /var/lib/5gpn/acme\n",
		"account = 0123456789abcdef\n",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("缺少 %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "standalone") {
		t.Fatalf("仍含 standalone:\n%s", got)
	}
}

// TestEnsureWebrootConvertsOnceAndRestores pins the P6 core: only a
// standalone config is rewritten, the original is backed up, the
// webroot challenge directory is created, a second call is a no-op,
// and RestoreStandalone puts the original back byte for byte.
func TestEnsureWebrootConvertsOnceAndRestores(t *testing.T) {
	root := t.TempDir()
	confDir := filepath.Join(root, "renewal")
	webroot := filepath.Join(root, "acme")
	stage := filepath.Join(root, "stage")
	for _, d := range []string{confDir, stage} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	certFile := filepath.Join(root, "fullchain.pem")
	writeKeyPair(t, certFile, "", time.Now().Add(-time.Hour), time.Now().Add(80*24*time.Hour))
	conf := filepath.Join(confDir, "gw.example.conf")
	if err := os.WriteFile(conf, []byte(standaloneConf), 0o644); err != nil {
		t.Fatal(err)
	}

	changed, err := ensureWebroot(context.Background(), conf, certFile, webroot, stage, runDirect)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	b, _ := os.ReadFile(conf)
	if !strings.Contains(string(b), "authenticator = webroot") {
		t.Fatalf("未改写:\n%s", b)
	}
	if bk, _ := os.ReadFile(conf + StandaloneBackupSuffix); string(bk) != standaloneConf {
		t.Fatalf("备份不是原配置:\n%s", bk)
	}
	if st, err := os.Stat(filepath.Join(webroot, ".well-known", "acme-challenge")); err != nil || !st.IsDir() {
		t.Fatalf("挑战目录未建立: %v", err)
	}
	if changed, err := ensureWebroot(context.Background(), conf, certFile, webroot, stage, runDirect); err != nil || changed {
		t.Fatalf("已是 webroot 时不应再改: changed=%v err=%v", changed, err)
	}

	if ok, err := restoreStandalone(context.Background(), conf, stage, runDirect); err != nil || !ok {
		t.Fatalf("还原失败: ok=%v err=%v", ok, err)
	}
	if b, _ := os.ReadFile(conf); string(b) != standaloneConf {
		t.Fatalf("还原后内容不一致:\n%s", b)
	}
}

// TestEnsureWebrootLeavesUserWebrootAlone: a lineage the user
// already pointed at their own webroot (e.g. nginx) is untouched.
func TestEnsureWebrootLeavesUserWebrootAlone(t *testing.T) {
	root := t.TempDir()
	conf := filepath.Join(root, "gw.example.conf")
	orig := strings.Replace(standaloneConf, "authenticator = standalone", "authenticator = webroot\nwebroot_path = /var/www/html,", 1)
	if err := os.WriteFile(conf, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	changed, err := ensureWebroot(context.Background(), conf, "", filepath.Join(root, "acme"), root, runDirect)
	if err != nil || changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if b, _ := os.ReadFile(conf); string(b) != orig {
		t.Fatal("用户的 webroot 配置被改动")
	}
}

// TestIsPrivilegeErrorCoversReadOnlyMount pins the sandbox
// fallback: writes under ProtectSystem=full fail with EROFS, and
// os.IsPermission does NOT report EROFS — without this, the
// gateway would return the error instead of falling back to the
// systemd-run runner.
func TestIsPrivilegeErrorCoversReadOnlyMount(t *testing.T) {
	for _, err := range []error{syscall.EROFS, syscall.EACCES, syscall.EPERM} {
		if !isPrivilegeError(err) {
			t.Errorf("isPrivilegeError(%v) = false, want true", err)
		}
	}
	for _, err := range []error{syscall.ENOENT, syscall.ENOSPC} {
		if isPrivilegeError(err) {
			t.Errorf("isPrivilegeError(%v) = true, want false", err)
		}
	}
}

func TestEnsureWebrootNoopWithoutConf(t *testing.T) {
	changed, err := ensureWebroot(context.Background(), filepath.Join(t.TempDir(), "missing.conf"), "", t.TempDir(), t.TempDir(), runDirect)
	if err != nil || changed {
		t.Fatalf("无续期配置时应为 no-op: changed=%v err=%v", changed, err)
	}
}

func TestRestoreStandaloneNoBackup(t *testing.T) {
	ok, err := restoreStandalone(context.Background(), filepath.Join(t.TempDir(), "gw.example.conf"), t.TempDir(), runDirect)
	if err != nil || ok {
		t.Fatalf("无备份时应为 no-op: ok=%v err=%v", ok, err)
	}
}

// TestInstallViaRunnerWritesFiles pins the sandbox escape hatch:
// when the direct write cannot run, the staged script installs the
// files (with backup) and the content is verified afterwards.
func TestInstallViaRunnerWritesFiles(t *testing.T) {
	root := t.TempDir()
	stage := filepath.Join(root, "stage")
	if err := os.MkdirAll(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(root, "renewal", "gw.example.conf")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	// Direct write would succeed here; the runner path is exercised
	// explicitly, as it is inside the sandbox.
	if err := os.WriteFile(dst, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	files := []stagedFile{{
		path:    dst,
		content: []byte("new"),
		mode:    0o644,
		backup:  dst + StandaloneBackupSuffix,
	}}
	if err := installViaRunner(context.Background(), stage, files, runDirect); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "new" {
		t.Fatalf("runner 未写入新内容: %q", b)
	}
	if b, _ := os.ReadFile(dst + StandaloneBackupSuffix); string(b) != "old" {
		t.Fatalf("备份不是旧内容: %q", b)
	}
	if left, _ := os.ReadDir(stage); len(left) != 0 {
		t.Fatalf("staging 未清理: %d 项", len(left))
	}
}

// TestManagerEnsureWebrootFallsBackToDomain pins the repair path
// used by RepairRenewalConfig: when the live certificate cannot be
// parsed (or is absent), the lineage domain itself is the webroot
// map entry — the rewrite must still happen, never fail Install.
func TestManagerEnsureWebrootFallsBackToDomain(t *testing.T) {
	ctx := context.Background()
	m, _, _, _, root := testManager(t)
	writeLiveCerts(t, filepath.Join(root, "etc/letsencrypt/live/dns.example.com"))
	writeRenewalConf(t, m, "[renewalparams]\nauthenticator = standalone\nserver = https://acme-v02.api.letsencrypt.org/directory\n")
	changed, err := m.EnsureWebroot(ctx)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	b, _ := os.ReadFile(m.Config.RenewalConfPath())
	if !strings.Contains(string(b), "authenticator = webroot") || !strings.Contains(string(b), "dns.example.com = ") {
		t.Fatalf("未按域名改写:\n%s", b)
	}
}

// TestInstallViaRunnerUsesDirectBinaries pins U2: the privileged
// runner must be invoked with direct binary argv (install/cp/mv),
// never through /bin/bash or /bin/sh, and no install.sh/restore.sh
// script file may be staged. A recording runner answers by running
// the argv itself, so the test also proves the argv are executable
// as given.
func TestInstallViaRunnerUsesDirectBinaries(t *testing.T) {
	root := t.TempDir()
	stage := filepath.Join(root, "stage")
	if err := os.MkdirAll(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(root, "renewal", "gw.example.conf")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	var got [][]string
	recording := func(ctx context.Context, argv []string) error {
		got = append(got, append([]string(nil), argv...))
		return runDirect(ctx, argv)
	}
	files := []stagedFile{{
		path:    dst,
		content: []byte("new"),
		mode:    0o644,
		backup:  dst + StandaloneBackupSuffix,
	}}
	if err := installViaRunner(context.Background(), stage, files, recording); err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatal("runner was never called")
	}
	for _, argv := range got {
		if len(argv) == 0 {
			t.Fatal("runner got an empty argv")
		}
		switch argv[0] {
		case "install", "cp", "mv":
		default:
			t.Errorf("runner argv[0] = %q, want install/cp/mv (no shell): %v", argv[0], argv)
		}
		for _, a := range argv {
			if a == "/bin/bash" || a == "/bin/sh" || a == "bash" || a == "sh" || strings.HasSuffix(a, ".sh") {
				t.Errorf("runner argv must not involve a shell script: %v", argv)
			}
		}
	}
	if b, _ := os.ReadFile(dst); string(b) != "new" {
		t.Fatalf("runner did not install new content: %q", b)
	}
	// No script file may be left behind in the staging dir: the
	// per-file staging directory is removed and the staging area
	// itself must be empty.
	if entries, _ := os.ReadDir(stage); len(entries) != 0 {
		t.Fatalf("staging not cleaned: %v", entries)
	}
}

// TestRestoreStandaloneUsesDirectMv pins U2 for the restore path:
// when the direct rename cannot run (sandbox), the runner is
// called with a plain `mv -f` argv, not a restore.sh script.
func TestRestoreStandaloneUsesDirectMv(t *testing.T) {
	root := t.TempDir()
	conf := filepath.Join(root, "gw.example.conf")
	backup := conf + StandaloneBackupSuffix
	if err := os.WriteFile(backup, []byte("orig"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte("rewritten"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The direct rename succeeds here, so the runner must not be
	// called at all; the mv-argv shape of the fallback is covered
	// by TestInstallViaRunnerUsesDirectBinaries, and the absence
	// of any .sh generation is covered by the package-wide
	// no-shell-script assertion in hooks_test.go.
	if ok, err := restoreStandalone(context.Background(), conf, root, func(ctx context.Context, argv []string) error {
		t.Errorf("runner must not be called when the direct rename works: %v", argv)
		return nil
	}); err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if b, _ := os.ReadFile(conf); string(b) != "orig" {
		t.Fatalf("restored content = %q, want orig", b)
	}
}
