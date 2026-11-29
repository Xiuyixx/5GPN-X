package install

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Bootstrap paths and repository, identical to install.sh.
const (
	// DefaultSourceDir is SOURCE_DIR in bootstrap_install
	// (PGW_SRC_DIR overrides it).
	DefaultSourceDir = "/opt/5gpn-source"
	// DefaultRuntimeDir is RUNTIME_DIR in bootstrap_install.
	DefaultRuntimeDir = "/opt/5gpn"
	// DefaultStateDir is the runtime state dir (/var/lib/5gpn:
	// the Bot offset and state files). The gateway unit declares
	// it writable (DefaultGatewayReadWritePaths) and the installer
	// creates it (installUnits); a missing entry fails the unit
	// with status=226/NAMESPACE.
	DefaultStateDir = "/var/lib/5gpn"
	// Repo is the GitHub repository (owner/name).
	Repo = "Xiuyixx/5GPN-X"
	// RepoURL is the clone URL bootstrap_install uses.
	RepoURL = "https://github.com/Xiuyixx/5GPN-X.git"
	// RepoBranch is the branch ResolveMain resolves when PGW_COMMIT
	// is unset.
	RepoBranch = "main"
)

var commitRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

// ResolveCommit lowercases and validates a commit: it must be a
// complete 40-hex SHA, exactly as bootstrap_install requires
// ("set PGW_COMMIT to a 40-hex commit and retry").
func ResolveCommit(commit string) (string, error) {
	commit = strings.ToLower(strings.TrimSpace(commit))
	if !commitRe.MatchString(commit) {
		return "", fmt.Errorf("unable to resolve a complete main commit; set PGW_COMMIT to a 40-hex commit and retry")
	}
	return commit, nil
}

// Mode is what bootstrap decides: a fresh install, an upgrade of an
// existing runtime, or "already current" (nothing to do).
type Mode string

const (
	// ModeInstall is a fresh install (or a retry of one that never
	// completed).
	ModeInstall Mode = "install"
	// ModeUpgrade upgrades an existing complete runtime, preserving
	// configuration and data.
	ModeUpgrade Mode = "upgrade"
)

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func fileNonEmpty(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Size() > 0
}

func isExecutable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Mode()&0o111 != 0
}

// AttemptMarker is the filename for an in-progress install/upgrade
// marker under the runtime dir (.install-attempt /
// .upgrade-attempt). The file holds mode/target/started lines, is
// written with umask 077 semantics (0600), and is removed only on
// success — a failed run leaves it behind as the retry signal.
func AttemptMarker(mode Mode) string {
	if mode == ModeUpgrade {
		return ".upgrade-attempt"
	}
	return ".install-attempt"
}

// WriteAttempt records an in-progress install/upgrade, mirroring
// the bootstrap printf into $ATTEMPT.
func WriteAttempt(baseDir string, mode Mode, target string) error {
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return err
	}
	content := fmt.Sprintf("mode=%s\ntarget=%s\nstarted=%s\n",
		mode, target, time.Now().UTC().Format(time.RFC3339))
	return writeFileAtomic(filepath.Join(baseDir, AttemptMarker(mode)),
		[]byte(content), 0o600)
}

// ReadAttempt returns the target recorded in an attempt marker
// ("", false when the marker is absent).
func ReadAttempt(baseDir string, mode Mode) (string, bool) {
	data, err := os.ReadFile(filepath.Join(baseDir, AttemptMarker(mode)))
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "target="); ok {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

// RemoveAttempt deletes an attempt marker. A missing marker is not
// an error.
func RemoveAttempt(baseDir string, mode Mode) error {
	err := os.Remove(filepath.Join(baseDir, AttemptMarker(mode)))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// ReadInstalledCommit returns the commit in .installed-commit
// ("", false when absent).
func ReadInstalledCommit(baseDir string) (string, bool) {
	data, err := os.ReadFile(filepath.Join(baseDir, ".installed-commit"))
	if err != nil {
		return "", false
	}
	commit := strings.TrimSpace(string(data))
	if commit == "" {
		return "", false
	}
	return commit, true
}

// WriteInstalledCommit publishes the installed commit atomically
// (temp file + rename), exactly as the bootstrap does after a
// successful install/upgrade. It must only be called on success: a
// resolved checkout is not a successful deployment.
func WriteInstalledCommit(baseDir, commit string) error {
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(baseDir, ".installed-commit"),
		[]byte(commit+"\n"), 0o600)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	// Sync the file before the rename, and the directory after
	// it: without both, a power loss can lose the new content
	// (or leave the old name) even though the rename returned.
	// This matters most for the .installed-commit marker, which
	// is the only record of which commit is deployed.
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	return fsyncDir(dir)
}

// fsyncDir persists a directory entry (a rename / create inside
// it) to disk.
func fsyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// ValidateSourceDir ports the bootstrap's source-path guards: the
// path must be absolute, contain no traversal or "." components, not
// be a symlink (real path must equal the nominal path), not equal
// the runtime dir, and not nest inside (or contain) it. Ancestor
// directories must be owned by the current user and not writable by
// others (sticky directories such as /tmp are allowed for ancestors
// above the immediate parent).
func ValidateSourceDir(sourceDir, runtimeDir string) error {
	if !filepath.IsAbs(sourceDir) {
		return fmt.Errorf("source path must be absolute: %q", sourceDir)
	}
	clean := filepath.Clean(sourceDir)
	if clean != sourceDir {
		return fmt.Errorf("source path must not contain traversal or . components: %q", sourceDir)
	}
	real, err := filepath.EvalSymlinks(sourceDir)
	if err == nil && real != clean {
		return fmt.Errorf("source path must not contain symlinks: %q resolves to %q", sourceDir, real)
	}
	runtimeReal, rerr := filepath.EvalSymlinks(runtimeDir)
	if rerr != nil {
		runtimeReal = filepath.Clean(runtimeDir)
	}
	sourceReal := clean
	if err == nil {
		sourceReal = real
	}
	if sourceReal == runtimeReal ||
		strings.HasPrefix(sourceReal, runtimeReal+string(os.PathSeparator)) ||
		strings.HasPrefix(runtimeReal, sourceReal+string(os.PathSeparator)) {
		return fmt.Errorf("source and runtime directories must be separate: %q vs %q", sourceDir, runtimeDir)
	}
	return checkSourceParents(sourceDir)
}

func checkSourceParents(sourceDir string) error {
	return checkSourceParentsForEuid(sourceDir, os.Geteuid())
}

// checkSourceParentsForEuid is checkSourceParents with the effective
// UID injected, so tests can exercise the non-root case (CI runs as
// the runner user under root-owned /tmp) without dropping privileges.
func checkSourceParentsForEuid(sourceDir string, euid int) error {
	parent := filepath.Dir(sourceDir)
	check := parent
	for check != "/" && check != "." && check != "" {
		info, err := os.Stat(check)
		if err != nil {
			// A missing ancestor is created later by mkdir -p; only
			// existing directories are guarded, as in the shell.
			check = filepath.Dir(check)
			continue
		}
		var owner, group uint32
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			owner = st.Uid
			group = st.Gid
		}
		perm := info.Mode().Perm()
		// An ancestor must belong to root or to the operator
		// running the installer — never to a third party who
		// could plant or swap the source tree under it. (The
		// previous check compared against euid only, so a
		// non-root operator — e.g. CI running as the runner
		// user under root-owned /tmp — was rejected with
		// "source parent must be root-owned: /tmp".)
		if owner != 0 && int(owner) != euid {
			return fmt.Errorf("source parent must be owned by root or the current user: %s", check)
		}
		// NB: FileMode.Perm() masks to 0777, so the sticky bit
		// must be read from the full mode, not from perm.
		sticky := info.Mode()&os.ModeSticky != 0
		// Writable by a non-root user: other-write, or
		// group-write when the group is not root. A root:root
		// 0770 directory is writable only by root, so its
		// group-write bit does not let any other user in (this
		// is also what Go's t.TempDir creates). The sticky bit
		// protects deeper ancestors (only the owner can rename
		// inside one); the immediate parent is held to the
		// strict rule either way.
		writableByOthers := perm&0o002 != 0 || (perm&0o020 != 0 && group != 0)
		if writableByOthers && (check == parent || !sticky) {
			return fmt.Errorf("source parent must not be writable by other users: %s", check)
		}
		check = filepath.Dir(check)
	}
	return nil
}

// GitRunner is the git surface bootstrap needs. The production
// implementation shells out to git; tests inject a fake that writes
// canned checkouts without touching the network.
type GitRunner interface {
	// ResolveMain resolves refs/heads/main on the remote (git
	// ls-remote) to a 40-hex commit.
	ResolveMain(ctx context.Context, repoURL string) (string, error)
	// CloneNoCheckout clones --no-checkout into dest.
	CloneNoCheckout(ctx context.Context, repoURL, dest string) error
	// Fetch fetches commit into an existing checkout.
	Fetch(ctx context.Context, dir, repoURL, commit string) error
	// Checkout detaches HEAD at commit in dir.
	Checkout(ctx context.Context, dir, commit string) error
	// RevParseHEAD returns `git rev-parse HEAD` in dir.
	RevParseHEAD(ctx context.Context, dir string) (string, error)
	// StatusPorcelain returns `git status --porcelain
	// --untracked-files=all --ignored` in dir ("" means clean).
	StatusPorcelain(ctx context.Context, dir string) (string, error)
}

// RealGitRunner shells out to the git binary.
type RealGitRunner struct{}

func (RealGitRunner) run(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	// Capture stderr separately: cmd.Output discards it, so a
	// failed git invocation used to report only the exit status
	// and whatever stdout happened to hold — never the actual
	// git error message.
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if se := strings.TrimSpace(stderr.String()); se != "" {
			if msg != "" {
				msg += ": " + se
			} else {
				msg = se
			}
		}
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "),
			err, msg)
	}
	return strings.TrimSpace(string(out)), nil
}

func (g RealGitRunner) ResolveMain(ctx context.Context, repoURL string) (string, error) {
	out, err := g.run(ctx, "", "ls-remote", repoURL, "refs/heads/"+RepoBranch)
	if err != nil {
		return "", fmt.Errorf("unable to resolve main from GitHub: %w", err)
	}
	fields := strings.Fields(out)
	if len(fields) == 0 {
		return "", fmt.Errorf("unable to resolve main from GitHub: empty ls-remote output")
	}
	return ResolveCommit(fields[0])
}

func (g RealGitRunner) CloneNoCheckout(ctx context.Context, repoURL, dest string) error {
	_, err := g.run(ctx, "", "clone", "--no-checkout", repoURL, dest)
	return err
}

func (g RealGitRunner) Fetch(ctx context.Context, dir, repoURL, commit string) error {
	_, err := g.run(ctx, dir, "fetch", repoURL, commit, "--quiet")
	return err
}

func (g RealGitRunner) Checkout(ctx context.Context, dir, commit string) error {
	_, err := g.run(ctx, dir, "checkout", "--quiet", "--detach", commit)
	return err
}

func (g RealGitRunner) RevParseHEAD(ctx context.Context, dir string) (string, error) {
	return g.run(ctx, dir, "rev-parse", "HEAD")
}

func (g RealGitRunner) StatusPorcelain(ctx context.Context, dir string) (string, error) {
	return g.run(ctx, dir, "status", "--porcelain", "--untracked-files=all", "--ignored")
}

// PrepareSource stages a clean checkout of commit and publishes it
// at sourceDir, mirroring stage_source / replace_source_atomically:
//
//   - an existing clean git checkout is fetched and checked out
//     in place (no staging, no archive);
//   - a dirty checkout, a non-git tree, or a missing tree is
//     replaced: the new tree is cloned + checked out + verified in a
//     staging directory first, the old tree is archived under
//     <source>.backup-<timestamp>/source (never deleted), and only
//     then is the staging tree renamed into place.
//
// The existing source is never touched until clone, checkout and
// commit verification have all succeeded.
func PrepareSource(ctx context.Context, git GitRunner, sourceDir, commit string) error {
	commit, err := ResolveCommit(commit)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(sourceDir, ".git")); err == nil {
		status, err := git.StatusPorcelain(ctx, sourceDir)
		if err != nil {
			return fmt.Errorf("check source status: %w", err)
		}
		if strings.TrimSpace(status) == "" {
			if err := git.Fetch(ctx, sourceDir, RepoURL, commit); err != nil {
				return fmt.Errorf("fetch source: %w", err)
			}
			if err := git.Checkout(ctx, sourceDir, commit); err != nil {
				return fmt.Errorf("checkout source: %w", err)
			}
			// The tree was clean before the checkout, but a
			// checkout can still leave it dirty (a hook, a
			// failed file write, a concurrent edit): verify
			// it is clean before building from it.
			if status, err := git.StatusPorcelain(ctx, sourceDir); err != nil {
				return fmt.Errorf("check source status after checkout: %w", err)
			} else if strings.TrimSpace(status) != "" {
				return fmt.Errorf("source tree is dirty after checkout at %s: %s", commit, strings.TrimSpace(status))
			}
			return verifySourceHEAD(ctx, git, sourceDir, commit)
		}
		// Dirty checkout: stage a clean tree and archive the old one.
		stage, err := stageSource(ctx, git, sourceDir, commit)
		if err != nil {
			return err
		}
		return replaceSourceAtomically(stage, sourceDir)
	}
	if _, err := os.Stat(sourceDir); err == nil {
		// Plain non-git tree: same treatment as a dirty checkout.
		stage, err := stageSource(ctx, git, sourceDir, commit)
		if err != nil {
			return err
		}
		return replaceSourceAtomically(stage, sourceDir)
	} else if !os.IsNotExist(err) {
		return err
	}
	stage, err := stageSource(ctx, git, sourceDir, commit)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(sourceDir), 0o755); err != nil {
		os.RemoveAll(stage)
		return err
	}
	if err := os.Rename(stage, sourceDir); err != nil {
		os.RemoveAll(stage)
		return fmt.Errorf("publish source checkout: %w", err)
	}
	return verifySourceHEAD(ctx, git, sourceDir, commit)
}

func stageSource(ctx context.Context, git GitRunner, sourceDir, commit string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(sourceDir), 0o755); err != nil {
		return "", err
	}
	stage, err := os.MkdirTemp(filepath.Dir(sourceDir), filepath.Base(sourceDir)+".staging.*")
	if err != nil {
		return "", err
	}
	// MkdirTemp created the directory; clone needs a non-existent
	// target, so remove it first.
	if err := os.Remove(stage); err != nil {
		return "", err
	}
	if err := git.CloneNoCheckout(ctx, RepoURL, stage); err != nil {
		os.RemoveAll(stage)
		return "", fmt.Errorf("unable to prepare a clean source checkout; existing source was preserved: %w", err)
	}
	if err := git.Checkout(ctx, stage, commit); err != nil {
		os.RemoveAll(stage)
		return "", fmt.Errorf("unable to prepare a clean source checkout; existing source was preserved: %w", err)
	}
	head, err := git.RevParseHEAD(ctx, stage)
	if err != nil || strings.ToLower(strings.TrimSpace(head)) != commit {
		os.RemoveAll(stage)
		return "", fmt.Errorf("unable to prepare a clean source checkout; existing source was preserved: commit verification failed")
	}
	return stage, nil
}

func replaceSourceAtomically(stage, sourceDir string) error {
	backup, err := os.MkdirTemp(filepath.Dir(sourceDir),
		filepath.Base(sourceDir)+".backup-"+time.Now().UTC().Format("20060102T150405Z")+".*")
	if err != nil {
		return fmt.Errorf("unable to reserve source backup; old source unchanged; prepared checkout: %s: %w", stage, err)
	}
	// MkdirTemp created the container; move the old tree inside it.
	if err := os.Rename(sourceDir, filepath.Join(backup, "source")); err != nil {
		return fmt.Errorf("unable to archive existing source; old source unchanged; prepared checkout: %s: %w", stage, err)
	}
	if err := os.Rename(stage, sourceDir); err != nil {
		return fmt.Errorf("unable to publish clean source; old source preserved at %s/source; prepared checkout: %s: %w", backup, stage, err)
	}
	// The new tree is in place: prune older source backups so
	// they do not accumulate on disk, keeping only the latest
	// one (the rollback copy for this replace).
	pruneSourceBackups(sourceDir)
	return nil
}

// pruneSourceBackups removes <source>.backup-*/ directories older
// than the newest one in the source's parent directory.
// Best-effort: a failure to list or remove one is not a prepare
// failure.
func pruneSourceBackups(sourceDir string) {
	parent := filepath.Dir(sourceDir)
	pattern := filepath.Join(parent, filepath.Base(sourceDir)+".backup-*")
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) <= 1 {
		return
	}
	type backup struct {
		path string
		mod  time.Time
	}
	var backups []backup
	for _, m := range matches {
		info, err := os.Stat(m)
		if err != nil || !info.IsDir() {
			continue
		}
		backups = append(backups, backup{m, info.ModTime()})
	}
	if len(backups) <= 1 {
		return
	}
	sort.Slice(backups, func(i, j int) bool { return backups[i].mod.After(backups[j].mod) })
	for _, b := range backups[1:] {
		_ = os.RemoveAll(b.path)
	}
}

func verifySourceHEAD(ctx context.Context, git GitRunner, sourceDir, commit string) error {
	head, err := git.RevParseHEAD(ctx, sourceDir)
	if err != nil {
		return fmt.Errorf("commit verification failed: %w", err)
	}
	if strings.ToLower(strings.TrimSpace(head)) != commit {
		return fmt.Errorf("commit verification failed: HEAD is %s, want %s", head, commit)
	}
	return nil
}
