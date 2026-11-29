package cert

import (
	"os"
	"path/filepath"
)

// Certbot hooks are Go-binary invocations, not shell scripts (U1):
// certbot executes the ACME auth/cleanup hooks as command strings
// and the renewal-hooks/{pre,post,deploy} entries as executable
// files, so both lanes point at the 5gpn-go binary instead of
// generated .sh files:
//
//   - --manual-auth-hook / --manual-cleanup-hook:
//     "<GoBinary> cert-hook auth|cleanup <challenge-dir>" — certbot
//     runs the command string, so the subcommand and its argument
//     travel in the renewal config itself. No file is installed.
//   - renewal-hooks/pre/5gpn.sh, post/5gpn.sh and
//     deploy/99-reload-mosdns.sh: symlinks to <GoBinary>. certbot
//     execs the file; 5gpn-go dispatches on argv[0] (see
//     cmd/5gpn-go: a pre/5gpn.sh argv[0] runs the pre hook, a
//     post/5gpn.sh runs the post hook, 99-reload-mosdns.sh runs the
//     deploy hook) or on an explicit `cert-hook` subcommand. The
//     filenames are retained: uninstall, upgrade snapshots and
//     5gpn-ctl reference them, and renaming would leave a stale
//     copy behind on upgrades.
//
// The hook behaviour is unchanged — only the execution vehicle:
// auth still publishes one challenge response per token, cleanup
// still removes it, pre still opens TCP/80 (and stops the gateway
// only while a standalone renewal config exists), post still
// removes the opening and restarts the gateway only if pre stopped
// it, deploy still copies the renewed certificates (no restart:
// the DoT KeyPair hot-loads them within 30 seconds, P6).

// InstallACMEHooks removes the legacy generated auth/cleanup .sh
// hook scripts (AuthHookPath/CleanupHookPath), if any are still
// present from an older install. It installs no files: certbot is
// given the Go-binary command strings (AuthHookCommand /
// CleanupHookCommand) instead, so there is no script for a renewal
// to execute. A missing legacy file is not an error.
func InstallACMEHooks(cfg Config) error {
	cfg = cfg.withDefaults()
	for _, p := range []string{cfg.AuthHookPath, cfg.CleanupHookPath} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// InstallRenewHook installs the deploy hook certbot runs after a
// renewal as a symlink to the Go binary (see the package comment):
// the renewed certificates are copied into /etc/mosdns/certs/ by
// Manager.RunRenewHook when certbot execs the link. It deliberately
// does NOT restart the gateway: the DoT server serves through a
// KeyPair that hot-loads the copied certificate within 30 seconds
// (P6). A stale .sh file at the same path is replaced, never left
// behind to run on the next renewal.
func InstallRenewHook(cfg Config) error {
	cfg = cfg.withDefaults()
	dir := filepath.Join(cfg.RenewalHooksDir, "deploy")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return installHookSymlink(filepath.Join(dir, DeployHookName), cfg.GoBinary)
}

// installHookSymlink makes path a symlink to target, replacing
// whatever is there now (a stale .sh file, a symlink to somewhere
// else, or nothing). A symlink already pointing at target is left
// untouched.
func installHookSymlink(path, target string) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			if got, err := os.Readlink(path); err == nil && got == target {
				return nil
			}
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.Symlink(target, path)
}
