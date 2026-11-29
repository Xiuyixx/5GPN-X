package install

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/Xiuyixx/5GPN-X/internal/service"
)

// UpgradeTransaction is the snapshot/rollback half of upgrade_code
// (install.sh): before any upgrade step mutates a path, the current
// content is copied into a transaction directory under the runtime
// dir; on failure every path is restored, the daemon is reloaded and
// the previously-active units are restarted; on success the snapshot
// is deleted. A rollback that itself fails keeps the snapshot on
// disk and says so (the shell's "snapshot retained" branch) instead
// of deleting the only copy of the old state.
type UpgradeTransaction struct {
	dir         string
	paths       []string
	snapshots   map[string]bool // index -> snapshot exists
	stage       string
	committed   bool
	rolledBack  bool
	activeUnits []string
}

// NewUpgradeTransaction snapshots paths (existing files, dirs and
// symlinks; missing paths are recorded as absent). The transaction
// directory is <baseDir>/.upgrade-txn.XXXXXX, mirroring the shell's
// mktemp -d "${BASE_DIR}/.upgrade-txn.XXXXXX".
func NewUpgradeTransaction(baseDir string, paths []string) (*UpgradeTransaction, error) {
	dir, err := os.MkdirTemp(baseDir, ".upgrade-txn.*")
	if err != nil {
		return nil, fmt.Errorf("create upgrade transaction dir: %w", err)
	}
	txn := &UpgradeTransaction{dir: dir, paths: paths, snapshots: map[string]bool{}}
	for i, path := range paths {
		if _, err := os.Lstat(path); err != nil {
			continue
		}
		if err := copyPath(path, filepath.Join(dir, fmt.Sprintf("%d", i))); err != nil {
			os.RemoveAll(dir)
			return nil, fmt.Errorf("snapshot %s: %w", path, err)
		}
		txn.snapshots[fmt.Sprintf("%d", i)] = true
	}
	return txn, nil
}

// Dir returns the transaction directory (for diagnostics and for
// the "snapshot retained" message).
func (t *UpgradeTransaction) Dir() string { return t.dir }

// SetStage records the current upgrade_stage label (dns-preflight,
// snapshot, sysctl-migration, deploy-code, offline-dns, renew-hook,
// quic-build, singbox-binary, retire-quic-proxy, restart-<unit>). It is
// what failure messages name, exactly as the shell's upgrade_stage
// variable did.
func (t *UpgradeTransaction) SetStage(stage string) { t.stage = stage }

// Stage returns the current stage label.
func (t *UpgradeTransaction) Stage() string { return t.stage }

// SetActiveUnits records the units that were active before the
// upgrade, for restart after a rollback.
func (t *UpgradeTransaction) SetActiveUnits(units []string) {
	t.activeUnits = append([]string(nil), units...)
}

// Commit deletes the snapshot and marks the transaction committed.
// It must only be called after every upgrade step succeeded.
func (t *UpgradeTransaction) Commit() error {
	if t.committed {
		return nil
	}
	t.committed = true
	if err := os.RemoveAll(t.dir); err != nil {
		return fmt.Errorf("remove upgrade transaction dir: %w", err)
	}
	return nil
}

// Rollback restores every snapshotted path (removing the new content
// first), runs daemonReload, and restarts the previously-active
// units. restart is called per unit and may be nil (no restarts).
// On any restore failure the snapshot is KEPT and the error names
// the transaction directory, so an operator can recover by hand.
// Rollback is idempotent: a second call after a successful rollback
// (or after Commit) is a no-op.
func (t *UpgradeTransaction) Rollback(ctx context.Context, daemonReload func(context.Context) error, restart func(context.Context, string) error) error {
	if t.committed || t.rolledBack {
		return nil
	}
	t.rolledBack = true
	var firstErr error
	fail := func(err error) {
		if firstErr == nil && err != nil {
			firstErr = err
		}
	}
	for i, path := range t.paths {
		key := fmt.Sprintf("%d", i)
		if err := os.RemoveAll(path); err != nil {
			fail(fmt.Errorf("rollback %s: remove new content: %w", path, err))
			continue
		}
		if !t.snapshots[key] {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			fail(fmt.Errorf("rollback %s: recreate parent: %w", path, err))
			continue
		}
		if err := copyPath(filepath.Join(t.dir, key), path); err != nil {
			fail(fmt.Errorf("rollback %s: restore snapshot: %w", path, err))
		}
	}
	if daemonReload != nil {
		fail(daemonReload(ctx))
	}
	if restart != nil {
		for _, unit := range t.activeUnits {
			fail(restart(ctx, unit))
		}
	}
	if firstErr != nil {
		// Keep the snapshot: it is the only copy of the old state.
		return fmt.Errorf("upgrade rollback needs attention (stage=%s); snapshot retained: %s: %w", t.stage, t.dir, firstErr)
	}
	_ = os.RemoveAll(t.dir)
	return nil
}

// copyPath copies a file, directory tree or symlink from src to dst
// (cp -a semantics for the cases the upgrader snapshots: regular
// files keep their mode, symlinks are recreated, directories are
// copied recursively).
func copyPath(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		_ = os.Remove(dst)
		return os.Symlink(target, dst)
	case info.IsDir():
		if err := os.MkdirAll(dst, info.Mode().Perm()); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyPath(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return nil
	case info.Mode().IsRegular():
		return copyFile(src, dst, info.Mode().Perm())
	default:
		return fmt.Errorf("unsupported file type %s: %s", info.Mode(), src)
	}
}

func copyFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, cpErr := io.Copy(out, in)
	syncErr := out.Sync()
	closeErr := out.Close()
	if cpErr != nil {
		return cpErr
	}
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	// OpenFile only applies the mode on creation; force it so a
	// pre-existing destination does not keep stale permissions.
	return os.Chmod(dst, perm)
}

// rename is os.Rename, indirected so tests can simulate a
// cross-device rename failure (EXDEV) without two filesystems.
var rename = os.Rename

// renameFile moves src to dst. os.Rename is atomic but fails with
// EXDEV when src and dst are on different filesystems: the
// self-update stages new binaries in /tmp (a tmpfs) and renames
// them into BinDir on the root filesystem, which fails with
// "invalid cross-device link" and aborts the update. On EXDEV,
// copy to a temp file in the destination directory and rename
// that into place — the rename stays atomic within the
// destination filesystem — then remove the source.
func renameFile(src, dst string) error {
	if err := rename(src, dst); err == nil {
		return nil
	} else if !errors.Is(err, syscall.EXDEV) {
		return err
	}
	tmp := dst + ".tmp-" + strconv.Itoa(os.Getpid())
	if err := copyFile(src, tmp, 0o755); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Remove(src)
	return nil
}

// UpgradeSnapshotPaths returns the paths an upgrade snapshots,
// mirroring upgrade_code's paths list with the Go replacements
// applied: the sing-box template unit instead of 5gpn-mihomo@, the
// gateway unit instead of mosdns/sniproxy units, no mihomo config
// dirs, and the rendered DNS config instead of the mosdns template.
func UpgradeSnapshotPaths(p Paths, sysctlFile string) []string {
	paths := []string{
		filepath.Join(p.BaseDir, "bin"),
		p.ConfDir(),
		p.RulesDefault,
		p.RulesFile,
		p.ExitsDir,
		// The pre-fix10 exit location: an upgrade migrates files
		// out of it (manage.LegacyExitsDir), so a rollback to an
		// old binary — which still reads it — must restore it
		// too, or the migrated exits would be lost.
		"/etc/5gpn/exits",
		p.WireGuardDir,
		p.MosdnsDir,
		p.QUICDNSFile,
		filepath.Join(p.SystemdDir, UnitGateway),
		filepath.Join(p.SystemdDir, UnitQUICProxy),
		filepath.Join(p.SystemdDir, UnitSingBoxTemplate),
		filepath.Join(p.SystemdDir, UnitTgBot),
		filepath.Join(p.SystemdDir, UnitIOSSocket),
		"/usr/local/bin/update-mosdns-rules.sh",
		"/etc/letsencrypt/renewal-hooks/deploy/99-reload-mosdns.sh",
	}
	if sysctlFile != "" {
		paths = append(paths, sysctlFile)
	}
	// U5: RemoveLegacyUnits deletes the replaced units during the
	// upgrade; snapshot them so a failed upgrade rolls them back
	// instead of leaving them deleted.
	for _, unit := range service.RemovedUnits() {
		paths = append(paths, filepath.Join(p.SystemdDir, unit))
	}
	// De-duplicate while preserving order (ConfDir may equal
	// BaseDir/etc, MosdnsDir may overlap, ...).
	seen := map[string]bool{}
	out := make([]string, 0, len(paths))
	for _, path := range paths {
		path = filepath.Clean(path)
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		out = append(out, path)
	}
	return out
}
