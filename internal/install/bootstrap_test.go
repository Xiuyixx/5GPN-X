package install

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testCommit = "0123456789abcdef0123456789abcdef01234567"

func TestResolveCommit(t *testing.T) {
	if got, err := ResolveCommit(strings.ToUpper(testCommit)); err != nil || got != testCommit {
		t.Errorf("ResolveCommit(uppercase) = %q, %v", got, err)
	}
	// Leading/trailing whitespace is trimmed, as in the shell.
	if got, err := ResolveCommit("  " + testCommit + "\n"); err != nil || got != testCommit {
		t.Errorf("ResolveCommit(padded) = %q, %v", got, err)
	}
	for _, bad := range []string{"", "abc", "0123456789abcdef0123456789abcdef0123456g", "0123456789abcdef0123456789abcdef012345678", "0123456789abcdef0123456789abcdef01234567x"} {
		if _, err := ResolveCommit(bad); err == nil {
			t.Errorf("ResolveCommit(%q) = nil error", bad)
		}
	}
}

func TestDecideMode(t *testing.T) {
	// Fresh tree: install.
	if got := DecideMode(testCommit, "", false, false); got != ModeInstall {
		t.Errorf("fresh = %v, want install", got)
	}
	// Runtime complete but a different commit: upgrade.
	if got := DecideMode(testCommit, strings.Repeat("a", 40), true, false); got != ModeUpgrade {
		t.Errorf("complete, other commit = %v, want upgrade", got)
	}
	// Same commit installed, no attempt marker: current.
	if got := DecideMode(testCommit, testCommit, true, false); got != ModeCurrent {
		t.Errorf("same commit = %v, want current", got)
	}
	// An attempt marker means the last run did not finish: upgrade
	// again (re-run), never "current".
	if got := DecideMode(testCommit, testCommit, true, true); got != ModeUpgrade {
		t.Errorf("same commit + attempt = %v, want upgrade", got)
	}
}

func TestCheckRuntimeComplete(t *testing.T) {
	root := t.TempDir()
	runtime := filepath.Join(root, "5gpn")
	confDir := filepath.Join(runtime, "etc")
	mosdnsDir := filepath.Join(root, "mosdns")
	goBin := filepath.Join(runtime, "bin", "5gpn-go")
	// Marker alone is enough.
	writeFile(t, filepath.Join(runtime, ".installed-commit"), testCommit+"\n")
	if !CheckRuntimeComplete(runtime, confDir, mosdnsDir, goBin) {
		t.Error("marker alone should count as complete")
	}
	// Or domain + DNS state + 5gpn-go binary.
	runtime2 := filepath.Join(root, "5gpn2")
	confDir2 := filepath.Join(runtime2, "etc")
	writeFile(t, filepath.Join(confDir2, ".domain"), "example.com")
	writeFile(t, filepath.Join(mosdnsDir, "config.yaml"), "x: y\n")
	writeFile(t, goBin, "#!/bin/sh\n")
	if err := os.Chmod(goBin, 0o755); err != nil {
		t.Fatal(err)
	}
	// 5gpn-go lives under runtime, not runtime2; use runtime2's binary.
	goBin2 := filepath.Join(runtime2, "bin", "5gpn-go")
	writeFile(t, goBin2, "#!/bin/sh\n")
	if err := os.Chmod(goBin2, 0o755); err != nil {
		t.Fatal(err)
	}
	if !CheckRuntimeComplete(runtime2, confDir2, mosdnsDir, goBin2) {
		t.Error("domain + dns + binary should count as complete")
	}
	// Missing the binary: incomplete.
	if err := os.Remove(goBin2); err != nil {
		t.Fatal(err)
	}
	if CheckRuntimeComplete(runtime2, confDir2, mosdnsDir, goBin2) {
		t.Error("missing 5gpn-go should count as incomplete")
	}
	// Non-executable binary: incomplete.
	writeFile(t, goBin2, "#!/bin/sh\n")
	if err := os.Chmod(goBin2, 0o644); err != nil {
		t.Fatal(err)
	}
	if CheckRuntimeComplete(runtime2, confDir2, mosdnsDir, goBin2) {
		t.Error("non-executable 5gpn-go should count as incomplete")
	}
}

func TestAttemptAndInstalledCommitMarkers(t *testing.T) {
	root := t.TempDir()
	if err := WriteAttempt(root, ModeInstall, testCommit); err != nil {
		t.Fatal(err)
	}
	got, ok := ReadAttempt(root, ModeInstall)
	if !ok || got != testCommit {
		t.Fatalf("ReadAttempt = %q, %v", got, ok)
	}
	if _, ok := ReadAttempt(root, ModeUpgrade); ok {
		t.Error("upgrade attempt should not exist")
	}
	if err := WriteInstalledCommit(root, testCommit); err != nil {
		t.Fatal(err)
	}
	got, ok = ReadInstalledCommit(root)
	if !ok || got != testCommit {
		t.Fatalf("ReadInstalledCommit = %q, %v", got, ok)
	}
	if err := RemoveAttempt(root, ModeInstall); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadAttempt(root, ModeInstall); ok {
		t.Error("attempt marker should be gone")
	}
	// Removing a missing marker is a no-op.
	if err := RemoveAttempt(root, ModeInstall); err != nil {
		t.Errorf("RemoveAttempt(missing) = %v", err)
	}
}

func TestValidateSourceDir(t *testing.T) {
	// The happy path needs a directory whose whole ancestor chain
	// is root-owned and not group/other-writable: this sandbox runs
	// as root and /tmp is 0777 without the sticky bit, so a TempDir
	// under /tmp always fails checkSourceParents. /root is 0700
	// root-owned, so use a temp dir there (removed on cleanup).
	root, err := os.MkdirTemp("/root", "5gpn-src-test-*")
	if err != nil {
		t.Skipf("cannot create root-owned temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	good := filepath.Join(root, "src")
	if err := os.MkdirAll(good, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSourceDir(good, filepath.Join(root, "runtime")); err != nil {
		t.Errorf("happy path: %v", err)
	}
	if err := ValidateSourceDir("relative/path", filepath.Join(root, "runtime")); err == nil {
		t.Error("relative source should be rejected")
	}
	if err := ValidateSourceDir(root+"/a/../src", filepath.Join(root, "runtime")); err == nil {
		t.Error("traversal source should be rejected")
	}
	if err := ValidateSourceDir(filepath.Join(root, "runtime"), filepath.Join(root, "runtime")); err == nil {
		t.Error("source == runtime should be rejected")
	}
	if err := ValidateSourceDir(filepath.Join(root, "runtime", "sub"), filepath.Join(root, "runtime")); err == nil {
		t.Error("source inside runtime should be rejected")
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSourceDir(link, filepath.Join(root, "runtime")); err == nil {
		t.Error("symlinked source should be rejected")
	}
}

// fakeGit records calls and answers from scripted state; no git
// binary is ever invoked.
type fakeGit struct {
	head     string // RevParseHEAD answer
	status   string // StatusPorcelain answer ("" = clean)
	cloneErr error
	fetchErr error
	chkErr   error
	clones   []string
	fetches  []string
	chkouts  []string
}

func (f *fakeGit) ResolveMain(ctx context.Context, repoURL string) (string, error) {
	return testCommit, nil
}
func (f *fakeGit) CloneNoCheckout(ctx context.Context, repoURL, dest string) error {
	f.clones = append(f.clones, dest)
	if f.cloneErr != nil {
		return f.cloneErr
	}
	return os.MkdirAll(dest, 0o755)
}
func (f *fakeGit) Fetch(ctx context.Context, dir, repoURL, commit string) error {
	f.fetches = append(f.fetches, dir)
	return f.fetchErr
}
func (f *fakeGit) Checkout(ctx context.Context, dir, commit string) error {
	f.chkouts = append(f.chkouts, dir)
	return f.chkErr
}
func (f *fakeGit) RevParseHEAD(ctx context.Context, dir string) (string, error) {
	return f.head, nil
}
func (f *fakeGit) StatusPorcelain(ctx context.Context, dir string) (string, error) {
	return f.status, nil
}

func TestPrepareSourceCleanCheckout(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.MkdirAll(filepath.Join(src, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	git := &fakeGit{head: testCommit, status: ""}
	if err := PrepareSource(context.Background(), git, src, testCommit); err != nil {
		t.Fatalf("PrepareSource = %v", err)
	}
	if len(git.clones) != 0 {
		t.Errorf("clean checkout should not clone: %v", git.clones)
	}
	if len(git.fetches) != 1 || len(git.chkouts) != 1 {
		t.Errorf("clean checkout should fetch+checkout once: fetches=%v chkouts=%v", git.fetches, git.chkouts)
	}
}

func TestPrepareSourceDirtyCheckoutStagesAndArchives(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.MkdirAll(filepath.Join(src, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(src, "keep.txt"), "old tree\n")
	git := &fakeGit{head: testCommit, status: " M keep.txt\n"}
	if err := PrepareSource(context.Background(), git, src, testCommit); err != nil {
		t.Fatalf("PrepareSource = %v", err)
	}
	if len(git.clones) != 1 {
		t.Fatalf("expected one staging clone, got %v", git.clones)
	}
	// The old tree was archived, not deleted: a .backup-* sibling
	// holds the original file.
	matches, _ := filepath.Glob(filepath.Join(root, "src.backup-*"))
	if len(matches) != 1 {
		t.Fatalf("expected one backup dir, got %v", matches)
	}
	data, err := os.ReadFile(filepath.Join(matches[0], "source", "keep.txt"))
	if err != nil || string(data) != "old tree\n" {
		t.Fatalf("archived keep.txt = %q, %v", data, err)
	}
	// The source dir itself is now the fresh checkout (empty staging
	// clone in the fake).
	if _, err := os.Stat(filepath.Join(src, "keep.txt")); !os.IsNotExist(err) {
		t.Error("source dir should be replaced by the fresh checkout")
	}
}

func TestPrepareSourceCheckoutFailureLeavesOldTree(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.MkdirAll(filepath.Join(src, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(src, "keep.txt"), "old tree\n")
	git := &fakeGit{head: testCommit, status: " M keep.txt\n", chkErr: errFake("checkout failed")}
	if err := PrepareSource(context.Background(), git, src, testCommit); err == nil {
		t.Fatal("expected checkout failure")
	}
	if _, err := os.Stat(filepath.Join(src, "keep.txt")); err != nil {
		t.Errorf("old tree must survive a failed checkout: %v", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(root, "src.backup-*")); len(matches) != 0 {
		t.Errorf("no backup should be created on failure, got %v", matches)
	}
}

func TestPrepareSourceMissingTree(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	git := &fakeGit{head: testCommit}
	if err := PrepareSource(context.Background(), git, src, testCommit); err != nil {
		t.Fatalf("PrepareSource = %v", err)
	}
	if len(git.clones) != 1 {
		t.Fatalf("missing tree should stage one clone, got %v", git.clones)
	}
	if info, err := os.Stat(src); err != nil || !info.IsDir() {
		t.Errorf("source dir should exist after staging rename: %v", err)
	}
}

func TestPrepareSourceHeadMismatch(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.MkdirAll(filepath.Join(src, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	git := &fakeGit{head: strings.Repeat("b", 40), status: ""}
	if err := PrepareSource(context.Background(), git, src, testCommit); err == nil {
		t.Fatal("HEAD mismatch should fail commit verification")
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

type fakeErr string

func (e fakeErr) Error() string { return string(e) }

func errFake(msg string) error { return fakeErr(msg) }
