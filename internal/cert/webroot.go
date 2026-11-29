// standalone -> webroot renewal rewrite: the P6 port of 5gpn-next's
// certrenew.EnsureWebroot / RestoreStandalone
// (internal/certrenew/webroot.go), adapted to our layout.
//
// Why webroot, and why /var/lib/5gpn/acme:
//   - standalone requires certbot to bind :80 itself, so every timer
//     renewal had to stop the gateway; the gateway owns :80
//     permanently, so a standalone renewal could never bind it and
//     failed forever (N4). webroot lets certbot write the challenge
//     file and the gateway answer it on :80 — renewal never stops
//     any service and never interrupts traffic.
//   - The webroot directory is /var/lib/5gpn/acme (the 5gpn-next
//     layout /var/lib/5gpn-next/acme, mapped onto our data dir):
//     persistent across reboots (unlike the /run/5gpn
//     manual-auth-hook spool, which is tmpfs and belongs to the
//     --manual lane), already under the gateway unit's
//     ReadWritePaths, and never written by the auth hook, so the two
//     challenge lanes cannot delete each other's files. The gateway
//     answers webroot challenges from
//     <webroot>/.well-known/acme-challenge/<token> as a file
//     fallback in ingress.ACMEChallenges.Get.
//   - Only a stored `authenticator = standalone` is rewritten. A
//     lineage the user already set to webroot (e.g. in front of an
//     nginx) or to manual (our fresh-install path, N4) is left
//     alone. The original config is backed up as
//     <name>.conf.5gpn-standalone; certbot only reads *.conf in the
//     renewal directory, so the backup is never picked up as a
//     second lineage.
//
// The gateway unit runs with ProtectSystem=full, so /etc is
// read-only inside it and /etc/letsencrypt is not in
// ReadWritePaths. Writes to the renewal config therefore go
// through writePrivileged: try the direct write first (works for
// 5gpn-ctl and any unsandboxed caller), and on a permission error
// fall back to a transient systemd-run unit that runs the install
// outside the sandbox — the same escape hatch 5gpn-next uses.
package cert

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// DefaultWebrootDir is the certbot webroot for http-01 renewals.
// See the package comment above for why this directory (and not the
// /run/5gpn manual-auth-hook spool) holds webroot challenges.
const DefaultWebrootDir = "/var/lib/5gpn/acme"

// DefaultStateDir holds the P6 runtime state: the cert-alert and
// cert-renew timestamps the ExpiryWatcher reads, and the staging
// directory privileged writes use. It is already in the gateway
// unit's ReadWritePaths.
const DefaultStateDir = "/var/lib/5gpn"

// StandaloneBackupSuffix is appended to a renewal config before it
// is rewritten from standalone to webroot.
const StandaloneBackupSuffix = ".5gpn-standalone"

var authenticatorLine = regexp.MustCompile(`(?m)^[ \t]*authenticator[ \t]*=[ \t]*(\S+)[ \t]*$`)

// runFunc executes one privileged command outside the caller's
// sandbox (systemd-run in production, argv executed directly —
// never through a shell). Tests inject runDirect.
type runFunc func(ctx context.Context, argv []string) error

// runner returns the Manager's privileged runner, defaulting to the
// systemd-run escape hatch.
func (m *Manager) runner() runFunc {
	if m.Runner != nil {
		return m.Runner
	}
	return runOutsideSandbox
}

// EnsureWebroot rewrites this lineage's renewal config from
// standalone to webroot (see the package comment). It returns true
// when a rewrite happened. A missing renewal config, a missing
// certificate, or any authenticator other than standalone means
// there is nothing to do and returns (false, nil).
func (m *Manager) EnsureWebroot(ctx context.Context) (bool, error) {
	cfg := m.Config.withDefaults()
	conf := cfg.RenewalConfPath()
	certFile := ""
	if live, ok := resolveLiveDir(cfg.LiveDir()); ok {
		certFile = filepath.Join(live, "fullchain.pem")
	} else if fileNonEmpty(filepath.Join(cfg.MosdnsCertDir, "fullchain.pem")) {
		certFile = filepath.Join(cfg.MosdnsCertDir, "fullchain.pem")
	}
	return ensureWebroot(ctx, conf, certFile, cfg.WebrootDir, cfg.StateDir, m.runner())
}

func ensureWebroot(ctx context.Context, conf, certFile, webroot, stageDir string, run runFunc) (bool, error) {
	raw, err := os.ReadFile(conf)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	m := authenticatorLine.FindSubmatch(raw)
	if m == nil || string(m[1]) != "standalone" {
		return false, nil
	}
	domains, err := certDomains(certFile)
	if err != nil {
		// The lineage name is the domain for our layout
		// (<domain>.conf); a missing or unparsable certificate
		// must not block the rewrite — the webroot map only
		// needs the lineage domain for a single-domain cert.
		domains = []string{strings.TrimSuffix(filepath.Base(conf), ".conf")}
	}
	if err := os.MkdirAll(filepath.Join(webroot, ".well-known", "acme-challenge"), 0o755); err != nil {
		return false, err
	}
	next := webrootConf(string(raw), webroot, domains)
	backup := conf + StandaloneBackupSuffix
	if err := writePrivileged(ctx, conf, []byte(next), 0o644, stageDir, backup, run); err != nil {
		return false, err
	}
	got, err := os.ReadFile(conf)
	if err != nil || string(got) != next {
		return true, fmt.Errorf("续期配置写入后校验不一致")
	}
	return true, nil
}

// RestoreStandalone restores the pre-rewrite renewal config from its
// backup. Call it before rolling back to a version that cannot
// answer webroot challenges on :80, or the old version's renewal
// would neither stop the gateway nor be answered and would fail.
// Returns true when a backup was restored.
func (m *Manager) RestoreStandalone(ctx context.Context) (bool, error) {
	cfg := m.Config.withDefaults()
	return restoreStandalone(ctx, cfg.RenewalConfPath(), cfg.StateDir, m.runner())
}

// isPrivilegeError reports whether err is a write failure the
// privileged runner can fix. os.IsPermission covers EACCES/EPERM,
// but a read-only mount (ProtectSystem=full in the gateway unit)
// fails writes with EROFS, which IsPermission does NOT report —
// without this check the sandbox path would return the error
// instead of falling back to systemd-run.
func isPrivilegeError(err error) bool {
	return os.IsPermission(err) || errors.Is(err, syscall.EROFS)
}

func restoreStandalone(ctx context.Context, conf, stageDir string, run runFunc) (bool, error) {
	backup := conf + StandaloneBackupSuffix
	if _, err := os.Stat(backup); err != nil {
		return false, nil
	}
	// A rename is the restore: move the backup back over the
	// rewritten config. Direct rename works unsandboxed; inside
	// the gateway sandbox it falls back to the runner, which runs
	// `mv` directly outside the sandbox — no shell script.
	if err := os.Rename(backup, conf); err == nil {
		return true, nil
	} else if !isPrivilegeError(err) {
		return false, err
	}
	if err := run(ctx, []string{"mv", "-f", backup, conf}); err != nil {
		return false, err
	}
	return true, nil
}

// webrootConf replaces the standalone authenticator with webroot in
// [renewalparams] and appends the [[webroot_map]] in certbot's own
// format (one line per domain). Everything else in the file —
// account, server, key type, hooks — is preserved byte for byte.
func webrootConf(raw, webroot string, domains []string) string {
	out := authenticatorLine.ReplaceAllString(raw,
		"authenticator = webroot\nwebroot_path = "+webroot+",")
	out = strings.TrimRight(out, "\n") + "\n[[webroot_map]]\n"
	for _, d := range domains {
		out += d + " = " + webroot + "\n"
	}
	return out
}

// certDomains reads the DNS names off a PEM certificate file.
func certDomains(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("%s 不是 PEM 证书", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	if len(cert.DNSNames) == 0 {
		return nil, fmt.Errorf("证书 %s 没有域名", path)
	}
	return cert.DNSNames, nil
}

// stagedFile is one file a privileged install writes.
type stagedFile struct {
	path    string
	content []byte
	mode    os.FileMode
	// backup, when non-empty, is copied from path before the
	// install, but only if it does not already exist (first
	// rewrite keeps the original; later rewrites keep it).
	backup string
}

// writePrivileged writes data to path (creating the parent directory
// when needed), first directly and — on a permission error, which is
// what ProtectSystem=full produces inside the gateway — via the
// privileged runner. backup, when non-empty, preserves the previous
// content at backup before overwriting (only if backup is absent).
func writePrivileged(ctx context.Context, path string, data []byte, perm os.FileMode, stageDir, backup string, run runFunc) error {
	// Best effort: preserve the previous content at backup first
	// when asked (only if backup is absent — the first rewrite
	// keeps the original; later rewrites keep it). A failed direct
	// backup is not fatal: the runner script retries it.
	if backup != "" {
		if _, err := os.Stat(backup); os.IsNotExist(err) {
			if prev, err := os.ReadFile(path); err == nil {
				_ = os.WriteFile(backup, prev, 0o644)
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		if !isPrivilegeError(err) {
			return err
		}
		// Privilege error: fall through to the runner below.
		// (Inside the gateway sandbox ProtectSystem=full makes
		// /etc read-only, so this is the normal path there.)
	} else if err := writeFileDirect(path, data, perm); err == nil {
		return nil
	} else if !isPrivilegeError(err) {
		return err
	}
	return installViaRunner(ctx, stageDir, []stagedFile{{path: path, content: data, mode: perm, backup: backup}}, run)
}

func writeFileDirect(path string, data []byte, perm os.FileMode) error {
	if err := os.WriteFile(path, data, perm); err != nil {
		return err
	}
	return os.Chmod(path, perm)
}

// installViaRunner stages files under stageDir (writable inside the
// sandbox) and installs them outside the sandbox through run, one
// direct binary invocation per step (`install -d`, `cp -p` for the
// backup, `install -m`), then verifies the on-disk content matches.
// No shell script is generated and no shell is involved: the runner
// executes each argv directly (systemd-run in production), so there
// is no script file for an attacker or a stale hook to reuse.
func installViaRunner(ctx context.Context, stageDir string, files []stagedFile, run runFunc) error {
	tmp, err := os.MkdirTemp(stageDir, "cert-install-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for i, f := range files {
		src := filepath.Join(tmp, fmt.Sprintf("file-%d", i))
		if err := os.WriteFile(src, f.content, 0o600); err != nil {
			return err
		}
		if err := run(ctx, []string{"install", "-d", "-m", "755", filepath.Dir(f.path)}); err != nil {
			return err
		}
		if f.backup != "" {
			if _, err := os.Stat(f.backup); os.IsNotExist(err) {
				if err := run(ctx, []string{"cp", "-p", f.path, f.backup}); err != nil {
					return err
				}
			}
		}
		if err := run(ctx, []string{"install", "-m", fmt.Sprintf("%o", f.mode), src, f.path}); err != nil {
			return err
		}
	}
	for _, f := range files {
		got, err := os.ReadFile(f.path)
		if err != nil || string(got) != string(f.content) {
			return fmt.Errorf("%s 写入后校验不一致", f.path)
		}
	}
	return nil
}

// runOutsideSandbox runs one argv through a transient systemd unit:
// the gateway unit's ProtectSystem=full mounts /etc read-only, so
// only PID 1 (outside the sandbox) can write the renewal config
// and hooks. The staging directory must already be writable inside
// the sandbox (DefaultStateDir is in ReadWritePaths). The argv is
// executed directly — systemd-run does not invoke a shell, and no
// script file is staged for it.
func runOutsideSandbox(ctx context.Context, argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("systemd-run: empty command")
	}
	unit := fmt.Sprintf("5gpn-cert-%d", time.Now().UnixNano())
	args := append([]string{
		"--quiet", "--collect", "--wait",
		"--unit=" + unit,
		"--property=Type=oneshot",
	}, argv...)
	out, err := exec.CommandContext(ctx, "systemd-run", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemd-run 更新证书配置失败: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
