// certbot renewal pre/post hooks: the P6 port of 5gpn-next's
// certrenew.EnsureHooks (internal/certrenew/hooks.go), adapted to
// our service/table names.
//
// The hooks live in /etc/letsencrypt/renewal-hooks/{pre,post,deploy}
// as symlinks to the 5gpn-go binary (U1 — no .sh files any more;
// see hooks.go):
//   - pre (5gpn.sh): before certbot renews, insert a temporary
//     `tcp dport 80 accept` rule in the fgpn table (current, P4)
//     and the legacy inet filter table, so the Let's Encrypt
//     validator can reach the gateway's :80 challenge answer even
//     if the host has its own drop-by-default table (the fgpn
//     table itself no longer writes a public drop). Only when a
//     renewal config is STILL
//     standalone does it stop 5gpn-go to free :80 for certbot —
//     after EnsureWebroot there is no standalone config left, so
//     renewals never stop the gateway. It also stamps
//     /var/lib/5gpn/cert-renew-attempt for CheckRenewal.
//     Implemented by Manager.RunPreHook (hookrun.go).
//   - post (5gpn.sh): removes the temporary rules, stamps
//     /var/lib/5gpn/cert-renew-finished, and restarts the gateway
//     only if the pre hook stopped it (plus a fallback start when
//     the service is down but no state file says why).
//     Implemented by Manager.RunPostHook (hookrun.go).
//   - deploy (99-reload-mosdns.sh, the retained filename): the
//     deploy hook — copy the renewed certs into
//     /etc/mosdns/certs/. It no longer restarts the gateway: the
//     DoT KeyPair hot-loads the new certificate within 30 seconds
//     (see keypair.go). Implemented by Manager.RunRenewHook.
//
// EnsureHooks refreshes all three to the current version at gateway
// startup (self-update only replaces the binary, never re-runs the
// installer, so old machines would otherwise keep the old hooks
// forever — the exact failure 5gpn-next documents: an old pre hook
// that only stops the service without opening ACME 80 makes every
// renewal time out, and the certificate silently expires).
package cert

import (
	"context"
	"errors"
	"os"
	"path/filepath"
)

// PreHookHookName / PostHookName are the pre/post hook filenames.
// The deploy hook keeps its retained name (DeployHookName) because
// other modules reference it.
const (
	PreHookName  = "5gpn.sh"
	PostHookName = "5gpn.sh"
)

// renewalHooks is the full hook set EnsureHooks manages: kind,
// filename, and the symlink target (the Go binary). The deploy
// entry's behaviour is copy-only, no restart — the KeyPair
// hot-loads the new certificate.
type renewalHook struct{ kind, name string }

// EnsureHooks updates the certbot renewal hooks to the current
// version: each entry is a symlink to the Go binary. A symlink
// already pointing at the binary is left untouched; a stale .sh
// file (or a symlink elsewhere) is replaced. Content that already
// matches is left untouched; only a real change returns
// changed=true. A missing renewal-hooks directory (no certbot) is
// a no-op, not an error.
func (m *Manager) EnsureHooks(ctx context.Context) (bool, error) {
	cfg := m.Config.withDefaults()
	return ensureHooks(ctx, cfg.RenewalHooksDir, cfg.StateDir, cfg.GoBinary, m.runner())
}

func ensureHooks(ctx context.Context, dir, stageDir, goBinary string, run runFunc) (bool, error) {
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return false, nil
	}
	hooks := []renewalHook{
		{"pre", PreHookName},
		{"post", PostHookName},
		{"deploy", DeployHookName},
	}
	var stale []renewalHook
	for _, h := range hooks {
		if hookSymlinkCurrent(filepath.Join(dir, h.kind, h.name), goBinary) {
			continue
		}
		stale = append(stale, h)
	}
	if len(stale) == 0 {
		return false, nil
	}
	for _, h := range stale {
		if err := ensureHookSymlink(ctx, filepath.Join(dir, h.kind, h.name), goBinary, stageDir, run); err != nil {
			return false, err
		}
	}
	for _, h := range stale {
		if !hookSymlinkCurrent(filepath.Join(dir, h.kind, h.name), goBinary) {
			return true, errors.New(h.kind + " 钩子写入后校验不一致")
		}
	}
	return true, nil
}

// hookSymlinkCurrent reports whether path is already a symlink to
// target. A regular file (the retired .sh hook), a symlink
// elsewhere, or a missing file are all "not current".
func hookSymlinkCurrent(path, target string) bool {
	got, err := os.Readlink(path)
	return err == nil && got == target
}

// ensureHookSymlink installs one hook symlink. Try the direct path
// first (5gpn-ctl, installer, tests); the gateway sandbox falls
// back to the privileged runner (`rm` + `ln -sf`, direct binaries,
// no shell) per file.
func ensureHookSymlink(ctx context.Context, path, target, stageDir string, run runFunc) error {
	if err := installHookSymlink(path, target); err == nil {
		return nil
	} else if !isPrivilegeError(err) {
		return err
	}
	if err := run(ctx, []string{"rm", "-f", path}); err != nil {
		return err
	}
	if err := run(ctx, []string{"ln", "-sf", target, path}); err != nil {
		return err
	}
	if !hookSymlinkCurrent(path, target) {
		return errors.New(path + " 钩子写入后校验不一致")
	}
	return nil
}
