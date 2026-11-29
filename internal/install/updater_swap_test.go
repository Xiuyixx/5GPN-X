package install

// Regression tests for the 1.2.7 installer/updater audit fixes:
// H1 (backup both before swapping), H2 (atomic restore, continue
// past failures), H3 (backups never silently clobbered), H4 (swap
// journal + recovery + stale-temp sweep), M3 (version check covers
// both binaries), M9 (update lock), M12 (refuse a downgrade),
// L6 (Versions lists only complete pairs), L10 (prune old backups).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestUpdaterSwapBackupFailureLeavesBothOld (H1): if backing up
// the SECOND binary fails, the first binary must not already be
// swapped — both live binaries stay old.
func TestUpdaterSwapBackupFailureLeavesBothOld(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	// Make the 5gpn-ctl backup path a directory: the backup copy
	// for the second binary fails, after 5gpn-go was backed up.
	if err := os.MkdirAll(filepath.Join(backupDir, "5gpn-ctl.1.3.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Apply(context.Background(), ""); err == nil {
		t.Fatal("Apply should fail when the second backup copy fails")
	} else if !strings.Contains(err.Error(), "backup") {
		t.Fatalf("Apply error should name the backup: %v", err)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-go")); got != "old-go\n" {
		t.Errorf("5gpn-go was swapped despite the backup failure: %q", got)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-ctl")); got != "old-ctl\n" {
		t.Errorf("5gpn-ctl was swapped despite the backup failure: %q", got)
	}
	// The journal is dropped when nothing was swapped.
	if _, err := os.Stat(filepath.Join(backupDir, "swap-journal.json")); !os.IsNotExist(err) {
		t.Error("swap journal should be removed after a phase-1 backup failure")
	}
}

// TestUpdaterRestoreBinariesContinuesPastFailure (H2): a failed
// restore of 5gpn-go must not abandon the 5gpn-ctl restore, and a
// successful restore must land the exact backup content (the
// temp-file + rename mechanism, not a truncating copy).
func TestUpdaterRestoreBinariesContinuesPastFailure(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	// Live binaries are the NEW ones; the 5gpn-go backup is a
	// directory (unreadable as a file), the 5gpn-ctl backup is
	// the genuine old binary.
	writeFile(t, filepath.Join(binDir, "5gpn-go"), "new-go\n")
	writeFile(t, filepath.Join(binDir, "5gpn-ctl"), "new-ctl\n")
	if err := os.MkdirAll(filepath.Join(backupDir, "5gpn-go.1.3.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(backupDir, "5gpn-ctl.1.3.0"), "old-ctl\n")
	err := u.restoreBinaries("1.3.0")
	if err == nil {
		t.Fatal("restoreBinaries should report the 5gpn-go failure")
	}
	if !strings.Contains(err.Error(), "5gpn-go") {
		t.Fatalf("restore error should name 5gpn-go: %v", err)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-ctl")); got != "old-ctl\n" {
		t.Errorf("5gpn-ctl was not restored after the 5gpn-go failure: %q", got)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-go")); got != "new-go\n" {
		t.Errorf("5gpn-go should be untouched (its restore failed): %q", got)
	}
	// No restore temp files left behind.
	entries, err := os.ReadDir(binDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".restore-") || strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("stale restore temp left in BinDir: %s", e.Name())
		}
	}
}

// TestUpdaterExistingBackupFailsClosed (H3): an existing backup
// that differs from the live binary must fail the update instead
// of being silently overwritten (a retry after a partial swap
// would otherwise destroy the genuine old backup).
func TestUpdaterExistingBackupFailsClosed(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	writeFile(t, filepath.Join(backupDir, "5gpn-go.1.3.0"), "someone-elses-backup\n")
	if _, err := u.Apply(context.Background(), ""); err == nil {
		t.Fatal("Apply should refuse to overwrite a non-identical backup")
	} else if !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("Apply error should say it refuses to overwrite: %v", err)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-go")); got != "old-go\n" {
		t.Errorf("5gpn-go changed despite the failed update: %q", got)
	}
	if got := readFile(t, filepath.Join(backupDir, "5gpn-go.1.3.0")); got != "someone-elses-backup\n" {
		t.Errorf("existing backup was clobbered: %q", got)
	}
}

// TestUpdaterExistingIdenticalBackupKept (H3): an existing backup
// byte-identical to the live binary is kept (not re-copied, not
// an error) and the update proceeds — this is the retry-after-a-
// clean-backup path.
func TestUpdaterExistingIdenticalBackupKept(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	writeFile(t, filepath.Join(backupDir, "5gpn-go.1.3.0"), "old-go\n")
	writeFile(t, filepath.Join(backupDir, "5gpn-ctl.1.3.0"), "old-ctl\n")
	if _, err := u.Apply(context.Background(), ""); err != nil {
		t.Fatalf("Apply with identical existing backups: %v", err)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-go")); got != "new-go\n" {
		t.Errorf("5gpn-go = %q", got)
	}
	if got := readFile(t, filepath.Join(backupDir, "5gpn-go.1.3.0")); got != "old-go\n" {
		t.Errorf("identical backup should be kept unchanged: %q", got)
	}
}

// TestUpdaterSwapJournalRecovery (H4): a journal left by a
// process killed mid-swap is recovered at the start of the next
// Apply — the half-swapped binary is restored, the journal is
// deleted, and the update then proceeds (and says so).
func TestUpdaterSwapJournalRecovery(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	// Simulate the crash: 5gpn-go is already the NEW binary,
	// 5gpn-ctl is still old, and the journal records the swap.
	writeFile(t, filepath.Join(binDir, "5gpn-go"), "new-go\n")
	writeFile(t, filepath.Join(backupDir, "5gpn-go.1.3.0"), "old-go\n")
	writeFile(t, filepath.Join(backupDir, "5gpn-ctl.1.3.0"), "old-ctl\n")
	journal := swapJournal{Tag: "v1.3.1", FromVer: "1.3.0", BackedUp: []string{"5gpn-go", "5gpn-ctl"}, Swapped: []string{"5gpn-go"}}
	data, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, "swap-journal.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := u.Apply(context.Background(), "")
	if err != nil {
		t.Fatalf("Apply after a crashed swap: %v", err)
	}
	if !strings.Contains(res, "已恢复上次未完成的更新") {
		t.Errorf("Apply result should report the recovery: %q", res)
	}
	if _, err := os.Stat(filepath.Join(backupDir, "swap-journal.json")); !os.IsNotExist(err) {
		t.Error("swap journal should be deleted after recovery")
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-go")); got != "new-go\n" {
		t.Errorf("5gpn-go after recovery + install = %q", got)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-ctl")); got != "new-ctl\n" {
		t.Errorf("5gpn-ctl after recovery + install = %q", got)
	}
}

// TestRecoverSwapJournal restores a half-swapped pair directly
// and cleans up a journal that recorded nothing swapped.
func TestRecoverSwapJournal(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	ctx := context.Background()
	if recovered, err := u.recoverSwapJournal(ctx); err != nil || recovered {
		t.Fatalf("recoverSwapJournal with no journal = %v, %v", recovered, err)
	}
	// A journal that recorded nothing swapped is just cleaned up.
	writeFile(t, filepath.Join(backupDir, "5gpn-go.1.3.0"), "old-go\n")
	writeFile(t, filepath.Join(backupDir, "5gpn-ctl.1.3.0"), "old-ctl\n")
	writeJournal(t, backupDir, swapJournal{Tag: "v1.3.1", FromVer: "1.3.0", BackedUp: []string{"5gpn-go", "5gpn-ctl"}})
	if recovered, err := u.recoverSwapJournal(ctx); err != nil || recovered {
		t.Fatalf("recoverSwapJournal with nothing swapped = %v, %v", recovered, err)
	}
	if _, err := os.Stat(filepath.Join(backupDir, "swap-journal.json")); !os.IsNotExist(err) {
		t.Error("empty journal should be deleted")
	}
	// A journal naming a swapped binary restores it.
	writeFile(t, filepath.Join(binDir, "5gpn-go"), "new-go\n")
	writeJournal(t, backupDir, swapJournal{Tag: "v1.3.1", FromVer: "1.3.0", BackedUp: []string{"5gpn-go", "5gpn-ctl"}, Swapped: []string{"5gpn-go"}})
	if recovered, err := u.recoverSwapJournal(ctx); err != nil || !recovered {
		t.Fatalf("recoverSwapJournal with a swapped binary = %v, %v", recovered, err)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-go")); got != "old-go\n" {
		t.Errorf("5gpn-go after journal recovery = %q", got)
	}
	if _, err := os.Stat(filepath.Join(backupDir, "swap-journal.json")); !os.IsNotExist(err) {
		t.Error("journal should be deleted after recovery")
	}
}

func writeJournal(t *testing.T, backupDir string, j swapJournal) {
	t.Helper()
	data, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, "swap-journal.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestUpdaterSweepStaleSwapTemps (H4/M2): stale swap temp files
// in BinDir are removed when a swap starts; unrelated files are
// left alone.
func TestUpdaterSweepStaleSwapTemps(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	for _, stale := range []string{"5gpn-go.tmp-12345", "5gpn-ctl.tmp-999", ".tmp-abc", ".restore-xyz"} {
		writeFile(t, filepath.Join(binDir, stale), "stale\n")
	}
	writeFile(t, filepath.Join(binDir, "keep-me"), "keep\n")
	if _, err := u.Apply(context.Background(), ""); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, stale := range []string{"5gpn-go.tmp-12345", "5gpn-ctl.tmp-999", ".tmp-abc", ".restore-xyz"} {
		if _, err := os.Stat(filepath.Join(binDir, stale)); !os.IsNotExist(err) {
			t.Errorf("stale swap temp %s was not swept", stale)
		}
	}
	if got := readFile(t, filepath.Join(binDir, "keep-me")); got != "keep\n" {
		t.Error("unrelated file in BinDir should not be swept")
	}
}

// TestUpdaterCheckNewVersionBothBinaries (M3): the post-swap
// version check must cover 5gpn-ctl as well as 5gpn-go — a
// 5gpn-ctl that still reports the old version fails the check
// even when 5gpn-go is correct.
func TestUpdaterCheckNewVersionBothBinaries(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	ctx := context.Background()
	versionByBinary := func(goVer, ctlVer string) {
		u.cfg.VersionOf = func(ctx context.Context, path string) (string, error) {
			if strings.HasSuffix(path, "5gpn-ctl") {
				return ctlVer, nil
			}
			return goVer, nil
		}
	}
	versionByBinary("1.3.1", "1.3.1")
	if err := u.checkNewVersion(ctx, "1.3.1"); err != nil {
		t.Errorf("both binaries at 1.3.1: %v", err)
	}
	versionByBinary("1.3.1", "1.3.0")
	if err := u.checkNewVersion(ctx, "1.3.1"); err == nil {
		t.Error("5gpn-ctl at the old version should fail the version check")
	} else if !strings.Contains(err.Error(), "5gpn-ctl") {
		t.Errorf("version error should name 5gpn-ctl: %v", err)
	}
	versionByBinary("1.3.0", "1.3.1")
	if err := u.checkNewVersion(ctx, "1.3.1"); err == nil {
		t.Error("5gpn-go at the old version should fail the version check")
	} else if !strings.Contains(err.Error(), "5gpn-go") {
		t.Errorf("version error should name 5gpn-go: %v", err)
	}
}

// TestUpdaterApplyLockHeld (M9): when another process holds the
// update lock file, Apply fails fast with "already in progress"
// instead of interleaving its backup/swap with the other update.
func TestUpdaterApplyLockHeld(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	lockPath := u.lockPath()
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	if _, err := u.Apply(context.Background(), ""); err == nil {
		t.Fatal("Apply should fail while another holder owns the lock")
	} else if !strings.Contains(err.Error(), "already in progress") {
		t.Fatalf("Apply error should say an update is already in progress: %v", err)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-go")); got != "old-go\n" {
		t.Errorf("5gpn-go changed despite the lock: %q", got)
	}
}

// TestUpdaterConcurrentApplySerialises (M9): two Applies started
// together — exactly one installs, the other fails fast with
// "already in progress" (it must not wait and then install over
// the just-installed binaries).
func TestUpdaterConcurrentApplySerialises(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	// A slow health check keeps the first Apply holding the lock
	// long enough for the second to hit it.
	slow := func() error {
		time.Sleep(300 * time.Millisecond)
		return nil
	}
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, slow)
	type result struct {
		res string
		err error
	}
	results := make(chan result, 2)
	for i := 0; i < 2; i++ {
		go func() {
			res, err := u.Apply(context.Background(), "")
			results <- result{res, err}
		}()
	}
	var succeeded, blocked int
	for i := 0; i < 2; i++ {
		r := <-results
		switch {
		case r.err == nil:
			succeeded++
		case strings.Contains(r.err.Error(), "already in progress"):
			blocked++
		default:
			t.Errorf("unexpected Apply error: %v", r.err)
		}
	}
	if succeeded != 1 || blocked != 1 {
		t.Errorf("concurrent Applies: succeeded=%d blocked=%d, want 1 and 1", succeeded, blocked)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-go")); got != "new-go\n" {
		t.Errorf("5gpn-go after concurrent Applies = %q", got)
	}
}

// TestUpdaterApplyRefusesDowngrade (M12): a release tag equal to
// or older than the current version is refused, with nothing
// installed and no backup taken.
func TestUpdaterApplyRefusesDowngrade(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	for _, current := range []string{"1.3.1", "1.4.0"} {
		u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
		u.cfg.CurrentVersion = current
		if _, err := u.Apply(context.Background(), ""); err == nil {
			t.Fatalf("Apply with CurrentVersion=%s should refuse v1.3.1", current)
		} else if !strings.Contains(err.Error(), "not newer") {
			t.Fatalf("Apply with CurrentVersion=%s: error should say not newer: %v", current, err)
		}
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-go")); got != "old-go\n" {
		t.Errorf("5gpn-go changed despite the refused downgrade: %q", got)
	}
	if entries, _ := os.ReadDir(backupDir); len(entries) != 0 {
		t.Errorf("a refused downgrade must not take backups, found %v", entries)
	}
}

// TestUpdaterVersionsListsOnlyCompletePairs (L6): a version is
// offered as a rollback target only when BOTH binaries have a
// backup for it.
func TestUpdaterVersionsListsOnlyCompletePairs(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	writeFile(t, filepath.Join(backupDir, "5gpn-go.1.3.0"), "old-go\n")
	if vers := u.Versions(); len(vers) != 0 {
		t.Fatalf("a lone 5gpn-go backup must not be listed: %v", vers)
	}
	writeFile(t, filepath.Join(backupDir, "5gpn-ctl.1.3.0"), "old-ctl\n")
	if vers := u.Versions(); len(vers) != 1 || vers[0] != "1.3.0" {
		t.Fatalf("complete pair should be listed: %v", vers)
	}
}

// TestExtractBinariesRejectsDuplicates (L4): a tarball with the
// same binary twice is rejected — the second entry must not
// silently overwrite the first.
func TestExtractBinariesRejectsDuplicates(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, body := range []string{"first\n", "second\n"} {
		if err := tw.WriteHeader(&tar.Header{Name: "5gpn-go", Mode: 0o755, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	tarball := filepath.Join(dir, "dup.tar.gz")
	if err := os.WriteFile(tarball, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := extractBinaries(tarball, dir); err == nil {
		t.Fatal("extractBinaries should reject a duplicate entry")
	} else if !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("extract error should name the duplicate: %v", err)
	}
}

// TestExtractBinariesCapsFileSize (L4): a binary entry larger
// than maxBinaryBytes is rejected (the header size is not
// trusted) and its partial file is removed.
func TestExtractBinariesCapsFileSize(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	big := int64(maxBinaryBytes + 1)
	if err := tw.WriteHeader(&tar.Header{Name: "5gpn-go", Mode: 0o755, Size: big}); err != nil {
		t.Fatal(err)
	}
	// Zeros compress to almost nothing, so the 65 MiB tarball
	// stays small in memory.
	zeros := make([]byte, 1<<20)
	for written := int64(0); written < big; {
		n := int64(len(zeros))
		if written+n > big {
			n = big - written
		}
		if _, err := tw.Write(zeros[:n]); err != nil {
			t.Fatal(err)
		}
		written += n
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	tarball := filepath.Join(dir, "big.tar.gz")
	if err := os.WriteFile(tarball, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := extractBinaries(tarball, dir); err == nil {
		t.Fatal("extractBinaries should reject an oversized entry")
	} else if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("extract error should name the size cap: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "5gpn-go")); !os.IsNotExist(err) {
		t.Error("oversized entry's partial file should be removed")
	}
}

// TestUpdaterDownloadCapsSize (L4): a download larger than
// maxDownloadBytes aborts and removes the partial file.
func TestUpdaterDownloadCapsSize(t *testing.T) {
	binDir, backupDir := testUpdaterEnv(t)
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		zeros := make([]byte, 1<<20)
		for written := int64(0); written < maxDownloadBytes+1; {
			n := int64(len(zeros))
			if written+n > maxDownloadBytes+1 {
				n = maxDownloadBytes + 1 - written
			}
			if _, err := w.Write(zeros[:n]); err != nil {
				return
			}
			written += n
		}
	}))
	defer big.Close()
	u, _, _, _ := newTestUpdater(t, big, binDir, backupDir, nil)
	dir := t.TempDir()
	if _, err := u.download(context.Background(), big.URL, dir, "huge.bin"); err == nil {
		t.Fatal("download should reject a body larger than the cap")
	} else if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("download error should name the size cap: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "huge.bin")); !os.IsNotExist(err) {
		t.Error("oversized download's partial file should be removed")
	}
}

// newest two versions and removes older backup pairs.
func TestUpdaterPruneBackupsKeepsTwo(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	now := time.Now()
	for i, ver := range []string{"1.2.7", "1.2.8", "1.2.9", "1.3.0"} {
		for _, binary := range []string{"5gpn-go", "5gpn-ctl"} {
			p := filepath.Join(backupDir, binary+"."+ver)
			writeFile(t, p, "backup\n")
			// Older versions get older mtimes so Versions()
			// orders them newest-first.
			mt := now.Add(-time.Duration(4-i) * time.Hour)
			if err := os.Chtimes(p, mt, mt); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := u.pruneBackups(2); err != nil {
		t.Fatalf("pruneBackups: %v", err)
	}
	for _, ver := range []string{"1.2.7", "1.2.8"} {
		for _, binary := range []string{"5gpn-go", "5gpn-ctl"} {
			if _, err := os.Stat(filepath.Join(backupDir, binary+"."+ver)); !os.IsNotExist(err) {
				t.Errorf("old backup %s.%s should be pruned", binary, ver)
			}
		}
	}
	for _, ver := range []string{"1.2.9", "1.3.0"} {
		for _, binary := range []string{"5gpn-go", "5gpn-ctl"} {
			if _, err := os.Stat(filepath.Join(backupDir, binary+"."+ver)); err != nil {
				t.Errorf("new backup %s.%s should be kept: %v", binary, ver, err)
			}
		}
	}
}
