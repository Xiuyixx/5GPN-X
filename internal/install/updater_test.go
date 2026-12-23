package install

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/service"
	"github.com/Xiuyixx/5GPN-X/internal/updatectx"
)

// fakeSystemctl records restarts and answers Status from a fixed
// state; every other method is a no-op success.
type fakeUpdaterSystemctl struct {
	restarts []string
	status   string
}

func (f *fakeUpdaterSystemctl) DaemonReload(ctx context.Context) error { return nil }
func (f *fakeUpdaterSystemctl) Enable(ctx context.Context, unit string, now bool) error {
	return nil
}
func (f *fakeUpdaterSystemctl) Disable(ctx context.Context, unit string, now bool) error {
	return nil
}
func (f *fakeUpdaterSystemctl) Start(ctx context.Context, unit string) error { return nil }
func (f *fakeUpdaterSystemctl) Stop(ctx context.Context, unit string) error  { return nil }
func (f *fakeUpdaterSystemctl) Restart(ctx context.Context, unit string) error {
	f.restarts = append(f.restarts, unit)
	return nil
}
func (f *fakeUpdaterSystemctl) Reload(ctx context.Context, unit string) error { return nil }
func (f *fakeUpdaterSystemctl) Status(ctx context.Context, unit string) string {
	if f.status == "" {
		return "active"
	}
	return f.status
}
func (f *fakeUpdaterSystemctl) UnitFileExists(ctx context.Context, unit string) bool { return true }

var _ service.Systemctl = (*fakeUpdaterSystemctl)(nil)

// makeReleaseTarball builds a tar.gz with 5gpn-go/5gpn-ctl
// contents and the matching sha256sum-format checksums line.
func makeReleaseTarball(t *testing.T, goContent, ctlContent string) (tarball []byte, checksums string, name string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range []struct {
		name, body string
	}{
		{"5gpn-go", goContent},
		{"5gpn-ctl", ctlContent},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o755, Size: int64(len(e.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	name, _ = assetNames("v1.3.1")
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:]) + "  " + name + "\n", name
}

// fakeGitHub serves one release (v1.3.1) with the tarball and
// checksums as assets.
func fakeGitHub(t *testing.T, tarball []byte, checksums, tarballName string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/Xiuyixx/5GPN-X/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"tag_name":"v1.3.1","body":"test release","assets":[
			{"name":%q,"browser_download_url":%q},
			{"name":%q,"browser_download_url":%q}]}`,
			tarballName, srv.URL+"/dl/"+tarballName,
			"5gpn-x-1.3.1-checksums.txt", srv.URL+"/dl/5gpn-x-1.3.1-checksums.txt")
	})
	mux.HandleFunc("/dl/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".tar.gz") {
			w.Write(tarball)
			return
		}
		fmt.Fprint(w, checksums)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func testUpdaterEnv(t *testing.T) (binDir, backupDir string) {
	t.Helper()
	root := t.TempDir()
	binDir = filepath.Join(root, "bin")
	backupDir = filepath.Join(root, "backups")
	os.MkdirAll(binDir, 0o755)
	os.WriteFile(filepath.Join(binDir, "5gpn-go"), []byte("old-go\n"), 0o755)
	os.WriteFile(filepath.Join(binDir, "5gpn-ctl"), []byte("old-ctl\n"), 0o755)
	return binDir, backupDir
}

func newTestUpdater(t *testing.T, srv *httptest.Server, binDir, backupDir string, healthy func() error) (*Updater, *fakeUpdaterSystemctl, *[]string, string) {
	t.Helper()
	ctl := &fakeUpdaterSystemctl{}
	var notified []string
	notifyPath := filepath.Join(t.TempDir(), "update-notify.json")
	u := NewUpdater(UpdaterConfig{
		Repo:           "Xiuyixx/5GPN-X",
		APIBase:        srv.URL,
		CurrentVersion: "1.3.0",
		BinDir:         binDir,
		BackupDir:      backupDir,
		Systemctl:      ctl,
		HealthCheck: func(ctx context.Context) error {
			if healthy != nil {
				return healthy()
			}
			return nil
		},
		HealthTimeout:    50 * time.Millisecond,
		Notify:           func(msg string) { notified = append(notified, msg) },
		UpdateNotifyPath: notifyPath,
		// The test tarballs hold text stubs, not executables:
		// report the fake release's version instead of execing
		// them. Tests that need a different answer override
		// u.cfg.VersionOf after construction.
		VersionOf: func(ctx context.Context, binary string) (string, error) {
			return "1.3.1", nil
		},
		// A real lock file in the temp dir, so Apply exercises
		// the flock path (and a second holder is actually
		// excluded) instead of the best-effort fallback.
		LockPath: filepath.Join(t.TempDir(), "update.lock"),
	})
	return u, ctl, &notified, notifyPath
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestUpdaterHasUpdate(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	ok, rel, err := u.HasUpdate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !ok || rel.Tag != "v1.3.1" {
		t.Fatalf("HasUpdate = %v, %+v", ok, rel)
	}

	// Same version: no update.
	u2 := NewUpdater(UpdaterConfig{Repo: "Xiuyixx/5GPN-X", APIBase: srv.URL, CurrentVersion: "1.3.1", BinDir: binDir, BackupDir: backupDir})
	ok, _, err = u2.HasUpdate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("HasUpdate must be false at the latest version")
	}
}

func TestUpdaterApplySuccess(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	u, ctl, notified, notifyPath := newTestUpdater(t, srv, binDir, backupDir, nil)
	res, err := u.Apply(context.Background(), "")
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !strings.Contains(res, "v1.3.1") {
		t.Fatalf("Apply result = %q", res)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-go")); got != "new-go\n" {
		t.Fatalf("5gpn-go = %q after update", got)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-ctl")); got != "new-ctl\n" {
		t.Fatalf("5gpn-ctl = %q after update", got)
	}
	if got := readFile(t, filepath.Join(backupDir, "5gpn-go.1.3.0")); got != "old-go\n" {
		t.Fatalf("backup 5gpn-go.1.3.0 = %q", got)
	}
	// Gateway restarts first, then the Bot restarts to the new
	// binary — that is what makes the next update work from the
	// Bot too.
	if len(ctl.restarts) != 2 || ctl.restarts[0] != "5gpn-go.service" || ctl.restarts[1] != "5gpn-tgbot.service" {
		t.Fatalf("restarts = %v, want [gateway bot]", ctl.restarts)
	}
	// The update-complete marker lets the restarted Bot report
	// the new version (the old Bot died mid-update).
	if got := readFile(t, notifyPath); !strings.Contains(got, "v1.3.1") {
		t.Fatalf("update-notify = %q, want v1.3.1", got)
	}
	if len(*notified) != 0 {
		t.Fatalf("success must not notify: %v", *notified)
	}
	if vers := u.Versions(); len(vers) != 1 || vers[0] != "1.3.0" {
		t.Fatalf("Versions = %v, want [1.3.0]", vers)
	}
}

func TestUpdaterApplyHealthFailureRollsBack(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	// Health checks fail for the whole post-update poll window
	// (two polls at the test's short timeout), then succeed after
	// the rollback.
	calls := 0
	healthy := func() error {
		calls++
		if calls <= 2 {
			return fmt.Errorf("DoT :853 unreachable")
		}
		return nil
	}
	u, ctl, notified, _ := newTestUpdater(t, srv, binDir, backupDir, healthy)
	res, err := u.Apply(context.Background(), "")
	if err == nil {
		t.Fatal("Apply with a failing health check must fail")
	}
	if !strings.Contains(res, "回退到 1.3.0") {
		t.Fatalf("Apply result = %q, want a rollback note", res)
	}
	// Old binaries are back in place.
	if got := readFile(t, filepath.Join(binDir, "5gpn-go")); got != "old-go\n" {
		t.Fatalf("5gpn-go = %q after rollback, want the old binary", got)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-ctl")); got != "old-ctl\n" {
		t.Fatalf("5gpn-ctl = %q after rollback, want the old binary", got)
	}
	// Two restarts: update, then rollback.
	if len(ctl.restarts) != 2 {
		t.Fatalf("restarts = %v, want update + rollback restarts", ctl.restarts)
	}
	// Notify exactly once, naming the rollback.
	if len(*notified) != 1 {
		t.Fatalf("notified %d times, want exactly once: %v", len(*notified), *notified)
	}
	if !strings.Contains((*notified)[0], "回退到 1.3.0") {
		t.Fatalf("notify = %q", (*notified)[0])
	}
}

// TestUpdaterApplyVersionMismatchRollsBack pins the version-check
// half of the self-update fix: a healthy gateway is not enough —
// when the swapped-in binary reports the old version (mislabelled
// tag, stale cached tarball), Apply must roll back instead of
// telling the admins "已更新到 v1.3.1" while the old version is
// still running.
func TestUpdaterApplyVersionMismatchRollsBack(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	u, ctl, notified, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	// The new binary still reports the old version.
	u.cfg.VersionOf = func(ctx context.Context, binary string) (string, error) {
		return "1.3.0", nil
	}
	res, err := u.Apply(context.Background(), "")
	if err == nil {
		t.Fatal("Apply with a version-mismatched binary must fail")
	}
	if !strings.Contains(res, "1.3.0") || !strings.Contains(res, "回退到 1.3.0") {
		t.Fatalf("Apply result = %q, want the mismatch named and a rollback", res)
	}
	// Old binaries are back in place.
	if got := readFile(t, filepath.Join(binDir, "5gpn-go")); got != "old-go\n" {
		t.Fatalf("5gpn-go = %q after rollback, want the old binary", got)
	}
	if len(ctl.restarts) != 2 {
		t.Fatalf("restarts = %v, want update + rollback restarts", ctl.restarts)
	}
	if len(*notified) != 1 {
		t.Fatalf("notified %d times, want exactly once: %v", len(*notified), *notified)
	}
}

func TestUpdaterApplyBadChecksumRefuses(t *testing.T) {
	tarball, _, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	// Corrupt the tarball after the checksums were computed.
	tarball[len(tarball)-1] ^= 0xff
	srv := fakeGitHub(t, tarball, "deadbeef  "+name+"\n", name)
	binDir, backupDir := testUpdaterEnv(t)
	u, ctl, notified, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	var lastStage string
	ctx := updatectx.With(context.Background(), 0, 0, func(stage string) { lastStage = stage })
	if _, err := u.Apply(ctx, ""); err == nil {
		t.Fatal("Apply with a bad checksum must fail")
	}
	if !strings.Contains(lastStage, "校验更新包") {
		t.Fatalf("unexpected last stage on checksum failure: %q", lastStage)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-go")); got != "old-go\n" {
		t.Fatalf("5gpn-go = %q, must be untouched after a refused update", got)
	}
	if len(ctl.restarts) != 0 {
		t.Fatalf("restarts = %v, want none after a refused update", ctl.restarts)
	}
	if len(*notified) != 0 {
		t.Fatalf("refused update must not notify: %v", *notified)
	}
}

// The 1.2.5 update failed on the server with "rename
// /tmp/5gpn-update-*/5gpn-go /opt/5gpn/bin/5gpn-go: invalid
// cross-device link": /tmp is a tmpfs, BinDir is on the root
// filesystem, and os.Rename cannot cross them. This test puts
// BinDir on a genuinely different filesystem than the /tmp
// staging dir (no rename injection), so it fails for real if
// the swap ever goes back to a bare os.Rename.
func TestUpdaterApplyCrossDeviceRename(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	root := crossDeviceDir(t, os.TempDir())
	if root == "" {
		t.Skip("no second filesystem available for a cross-device rename test")
	}
	binDir := filepath.Join(root, "bin")
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(binDir, "5gpn-go"), []byte("old-go\n"), 0o755)
	os.WriteFile(filepath.Join(binDir, "5gpn-ctl"), []byte("old-ctl\n"), 0o755)
	u, ctl, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	res, err := u.Apply(context.Background(), "")
	if err != nil {
		t.Fatalf("Apply with a cross-device rename: %v", err)
	}
	if !strings.Contains(res, "v1.3.1") {
		t.Fatalf("Apply result = %q", res)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-go")); got != "new-go\n" {
		t.Fatalf("5gpn-go = %q after update", got)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-ctl")); got != "new-ctl\n" {
		t.Fatalf("5gpn-ctl = %q after update", got)
	}
	if len(ctl.restarts) != 2 {
		t.Fatalf("restarts = %v, want gateway + Bot", ctl.restarts)
	}
}

// crossDeviceDir returns a fresh directory on a different
// filesystem than base, or "" when none is available. /dev/shm
// is a tmpfs on Linux, separate from /tmp.
func crossDeviceDir(t *testing.T, base string) string {
	t.Helper()
	var baseSt syscall.Stat_t
	if err := syscall.Stat(base, &baseSt); err != nil {
		t.Fatal(err)
	}
	for _, cand := range []string{"/dev/shm", "/run/shm"} {
		var st syscall.Stat_t
		if err := syscall.Stat(cand, &st); err != nil {
			continue
		}
		if st.Dev == baseSt.Dev {
			continue
		}
		dir, err := os.MkdirTemp(cand, "5gpn-crossdev-*")
		if err != nil {
			continue
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		return dir
	}
	return ""
}

func TestUpdaterRollback(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, checksums, name)
	binDir, backupDir := testUpdaterEnv(t)
	u, ctl, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	if _, err := u.Apply(context.Background(), ""); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// After the rollback the restored binary reports the old
	// version (Rollback verifies it — L5); the VersionOf stub
	// must follow the restored binaries, not keep returning the
	// new version.
	u.cfg.VersionOf = func(ctx context.Context, path string) (string, error) {
		return "1.3.0", nil
	}
	res, err := u.Rollback(context.Background(), "1.3.0")
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if !strings.Contains(res, "1.3.0") {
		t.Fatalf("Rollback result = %q", res)
	}
	if got := readFile(t, filepath.Join(binDir, "5gpn-go")); got != "old-go\n" {
		t.Fatalf("5gpn-go = %q after rollback", got)
	}
	// Apply restarts gateway + Bot, rollback restarts gateway +
	// Bot (the Bot must run the restored binaries too).
	if len(ctl.restarts) != 4 {
		t.Fatalf("restarts = %v, want update + rollback (gateway+bot each)", ctl.restarts)
	}
	// Unknown version: no backup, clean error.
	if _, err := u.Rollback(context.Background(), "9.9.9"); err == nil {
		t.Error("Rollback to a version with no backup must fail")
	}
}

func TestCompareVersions(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"v1.3.1", "1.3.0", 1},
		{"1.3.0", "v1.3.0", 0},
		{"1.2.0", "1.3.0", -1},
		{"1.10.0", "1.9.9", 1},
	} {
		got, err := compareVersions(tc.a, tc.b)
		if err != nil || got != tc.want {
			t.Errorf("compareVersions(%q, %q) = %d, %v, want %d", tc.a, tc.b, got, err, tc.want)
		}
	}
	if _, err := compareVersions("banana", "1.0.0"); err == nil {
		t.Error("unparsable version must be an error")
	}
}

// TestUpdaterDownloadRetriesTransientFailures pins the 1.2.15
// fix: the 1.2.14 Bot update failed with "context deadline
// exceeded (Client.Timeout ...)" because a slow download
// tripped the shared 60s client timeout and nothing retried
// it. A download that drops the connection and then answers
// 500 must be retried and succeed; on the old code (no retry)
// the first failure is fatal.
func TestUpdaterDownloadRetriesTransientFailures(t *testing.T) {
	tarball, _, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch attempts.Add(1) {
		case 1:
			// Drop the connection without a response.
			hj, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				return
			}
			conn.Close()
		case 2:
			http.Error(w, "upstream overloaded", http.StatusBadGateway)
		default:
			w.Write(tarball)
		}
	}))
	t.Cleanup(srv.Close)
	u := NewUpdater(UpdaterConfig{CurrentVersion: "1.3.0"})
	dir := t.TempDir()
	path, err := u.download(context.Background(), srv.URL+"/dl/"+name, dir, name)
	if err != nil {
		t.Fatalf("download with transient failures: %v", err)
	}
	if got := readFile(t, path); got != string(tarball) {
		t.Fatalf("downloaded %d bytes, want %d", len(got), len(tarball))
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("attempts = %d, want 3 (drop, 500, success)", got)
	}
}

// TestUpdaterDownloadTimeoutIsGenerous pins the 1.2.15
// timeout: asset downloads get a 10-minute client timeout,
// while the GitHub API fetch keeps the shared 60s timeout.
func TestUpdaterDownloadTimeoutIsGenerous(t *testing.T) {
	u := NewUpdater(UpdaterConfig{})
	if downloadTimeout != 10*time.Minute {
		t.Fatalf("downloadTimeout = %v, want 10m", downloadTimeout)
	}
	if got := u.downloadClient().Timeout; got != downloadTimeout {
		t.Fatalf("download client timeout = %v, want %v", got, downloadTimeout)
	}
	if got := u.httpClient().Timeout; got != 60*time.Second {
		t.Fatalf("API client timeout = %v, want 60s", got)
	}
}

// TestUpdaterDownloadDoesNotRetryNotFound pins the fail-fast
// half of the retry rule: a 404 is not transient, so the
// download must fail after exactly one attempt instead of
// burning retries on a release that does not exist.
func TestUpdaterDownloadDoesNotRetryNotFound(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	u := NewUpdater(UpdaterConfig{CurrentVersion: "1.3.0"})
	if _, err := u.download(context.Background(), srv.URL+"/dl/missing.tar.gz", t.TempDir(), "missing.tar.gz"); err == nil {
		t.Fatal("download of a missing asset must fail")
	} else if !strings.Contains(err.Error(), "404") {
		t.Fatalf("download error = %v, want a 404", err)
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("attempts = %d, want 1 (no retry on 404)", got)
	}
}

// singBoxScript is a shell-script stub standing in for the real
// sing-box binary: `version` prints the given version.
func singBoxScript(version string) string {
	return "#!/bin/sh\nif [ \"$1\" = version ]; then echo \"sing-box version " + version + "\"; exit 0; fi\nexit 2\n"
}

// makeSingBoxTarball builds a tar.gz with a sing-box entry whose
// script reports version.
func makeSingBoxTarball(t *testing.T, version string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := singBoxScript(version)
	if err := tw.WriteHeader(&tar.Header{Name: "sing-box", Mode: 0o755, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// writeSingBoxBin installs a fake sing-box binary reporting
// version into binDir.
func writeSingBoxBin(t *testing.T, binDir, version string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(binDir, "sing-box"), []byte(singBoxScript(version)), 0o755); err != nil {
		t.Fatal(err)
	}
}

// fakeGitHubWithSingBox serves the 5GPN-X release (v1.3.1) like
// fakeGitHub, plus the sing-box latest release (tag) and the
// sing-box tarball for any arch. Pass latest="" to make the
// sing-box API fail, and tarball=nil to make the download 404.
func fakeGitHubWithSingBox(t *testing.T, tarball []byte, checksums, tarballName, latest string, singBoxTarball []byte) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/Xiuyixx/5GPN-X/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"tag_name":"v1.3.1","body":"test release","assets":[
			{"name":%q,"browser_download_url":%q},
			{"name":%q,"browser_download_url":%q}]}`,
			tarballName, srv.URL+"/dl/"+tarballName,
			"5gpn-x-1.3.1-checksums.txt", srv.URL+"/dl/5gpn-x-1.3.1-checksums.txt")
	})
	mux.HandleFunc("/repos/SagerNet/sing-box/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		if latest == "" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		assetName := "sing-box-" + latest + "-linux-" + runtime.GOARCH + ".tar.gz"
		fmt.Fprintf(w, `{"tag_name":"v%s","assets":[{"name":%q,"browser_download_url":%q}]}`,
			latest, assetName, srv.URL+"/dl/"+assetName)
	})
	mux.HandleFunc("/dl/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/dl/sing-box-") {
			if singBoxTarball == nil {
				http.NotFound(w, r)
				return
			}
			w.Write(singBoxTarball)
			return
		}
		if strings.HasSuffix(r.URL.Path, ".tar.gz") {
			w.Write(tarball)
			return
		}
		fmt.Fprint(w, checksums)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// A newer sing-box release exists: Apply upgrades the binary
// before the gateway restarts, backs up the old one, and says
// so in the result.
func TestUpdaterApplyUpgradesSingBox(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	singBoxTarball := makeSingBoxTarball(t, "1.14.8")
	srv := fakeGitHubWithSingBox(t, tarball, checksums, name, "1.14.8", singBoxTarball)
	binDir, backupDir := testUpdaterEnv(t)
	writeSingBoxBin(t, binDir, "1.14.7")
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	res, err := u.Apply(context.Background(), "")
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !strings.Contains(res, "v1.3.1") || !strings.Contains(res, "sing-box 已升到 1.14.8") {
		t.Fatalf("Apply result = %q, want the 5GPN-X tag and the sing-box upgrade", res)
	}
	// The installed binary is the new one.
	got, err := os.ReadFile(filepath.Join(binDir, "sing-box"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "1.14.8") {
		t.Fatalf("sing-box binary = %q, want the 1.14.8 stub", got)
	}
	// The old binary is backed up for rollback.
	if got := readFile(t, filepath.Join(backupDir, "sing-box.1.14.7")); !strings.Contains(got, "1.14.7") {
		t.Fatalf("sing-box backup = %q, want the 1.14.7 stub", got)
	}
}

// The installed sing-box is already the latest: Apply skips the
// download and says so, without touching the binary.
func TestUpdaterApplyKeepsSingBoxWhenLatest(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHubWithSingBox(t, tarball, checksums, name, "1.14.7", nil)
	binDir, backupDir := testUpdaterEnv(t)
	writeSingBoxBin(t, binDir, "1.14.7")
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	res, err := u.Apply(context.Background(), "")
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !strings.Contains(res, "sing-box 已是最新 1.14.7") {
		t.Fatalf("Apply result = %q, want the already-latest note", res)
	}
	if got := readFile(t, filepath.Join(binDir, "sing-box")); !strings.Contains(got, "1.14.7") {
		t.Fatalf("sing-box binary = %q, must be untouched", got)
	}
	if _, err := os.Stat(filepath.Join(backupDir, "sing-box.1.14.7")); !os.IsNotExist(err) {
		t.Fatalf("no sing-box backup should exist when nothing was upgraded")
	}
}

// The sing-box latest check fails: Apply still succeeds (the
// 5GPN-X update must never fail because the optional sing-box
// upgrade could not reach GitHub) and says the binary is unchanged.
func TestUpdaterApplySingBoxFailureIsSoft(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHubWithSingBox(t, tarball, checksums, name, "", nil)
	binDir, backupDir := testUpdaterEnv(t)
	writeSingBoxBin(t, binDir, "1.14.7")
	u, _, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	res, err := u.Apply(context.Background(), "")
	if err != nil {
		t.Fatalf("Apply must succeed when the sing-box check fails: %v", err)
	}
	if !strings.Contains(res, "v1.3.1") || !strings.Contains(res, "sing-box 仍为 1.14.7") {
		t.Fatalf("Apply result = %q, want the update and the unchanged sing-box", res)
	}
	if got := readFile(t, filepath.Join(binDir, "sing-box")); !strings.Contains(got, "1.14.7") {
		t.Fatalf("sing-box binary = %q, must be untouched", got)
	}
}

// A newer sing-box is installed, but the post-update health
// check fails: the rollback restores the sing-box binary too,
// so a bad sing-box cannot strand the rolled-back gateway.
func TestUpdaterApplyRollsBackSingBoxOnHealthFailure(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	singBoxTarball := makeSingBoxTarball(t, "1.14.8")
	srv := fakeGitHubWithSingBox(t, tarball, checksums, name, "1.14.8", singBoxTarball)
	binDir, backupDir := testUpdaterEnv(t)
	writeSingBoxBin(t, binDir, "1.14.7")
	calls := 0
	healthy := func() error {
		calls++
		if calls <= 2 {
			return fmt.Errorf("DoT :853 unreachable")
		}
		return nil
	}
	u, _, notified, _ := newTestUpdater(t, srv, binDir, backupDir, healthy)
	res, err := u.Apply(context.Background(), "")
	if err == nil {
		t.Fatal("Apply with a failing health check must fail")
	}
	if !strings.Contains(res, "回退到 1.3.0") {
		t.Fatalf("Apply result = %q, want a rollback note", res)
	}
	if got := readFile(t, filepath.Join(binDir, "sing-box")); !strings.Contains(got, "1.14.7") {
		t.Fatalf("sing-box = %q after rollback, want the 1.14.7 binary back", got)
	}
	if len(*notified) != 1 {
		t.Fatalf("notified %d times, want exactly once: %v", len(*notified), *notified)
	}
}

// 5GPN-X is already current but a newer sing-box exists:
// UpgradeSingBox installs it, backs up the old binary, restarts
// the gateway so the bridges run the new binary, and does not
// restart the Bot (its binary did not change).
func TestUpgradeSingBoxUpgradesWhenNewer(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	singBoxTarball := makeSingBoxTarball(t, "1.14.9")
	srv := fakeGitHubWithSingBox(t, tarball, checksums, name, "1.14.9", singBoxTarball)
	binDir, backupDir := testUpdaterEnv(t)
	writeSingBoxBin(t, binDir, "1.14.7")
	u, ctl, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	res, err := u.UpgradeSingBox(context.Background())
	if err != nil {
		t.Fatalf("UpgradeSingBox: %v", err)
	}
	if !strings.Contains(res, "sing-box 已升到 1.14.9") {
		t.Fatalf("UpgradeSingBox result = %q, want the upgrade note", res)
	}
	if got := readFile(t, filepath.Join(binDir, "sing-box")); !strings.Contains(got, "1.14.9") {
		t.Fatalf("sing-box binary = %q, want the 1.14.9 stub", got)
	}
	if got := readFile(t, filepath.Join(backupDir, "sing-box.1.14.7")); !strings.Contains(got, "1.14.7") {
		t.Fatalf("sing-box backup = %q, want the 1.14.7 stub", got)
	}
	// The gateway restarted (bridges pick up the new binary);
	// the Bot did not (its binary is unchanged).
	if len(ctl.restarts) != 1 || ctl.restarts[0] != "5gpn-go.service" {
		t.Fatalf("restarts = %v, want only the gateway", ctl.restarts)
	}
}

// The installed sing-box is already the latest: UpgradeSingBox
// changes nothing and restarts nothing.
func TestUpgradeSingBoxSkipsWhenLatest(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHubWithSingBox(t, tarball, checksums, name, "1.14.9", nil)
	binDir, backupDir := testUpdaterEnv(t)
	writeSingBoxBin(t, binDir, "1.14.9")
	u, ctl, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	res, err := u.UpgradeSingBox(context.Background())
	if err != nil {
		t.Fatalf("UpgradeSingBox: %v", err)
	}
	if !strings.Contains(res, "sing-box 已是最新 1.14.9") {
		t.Fatalf("UpgradeSingBox result = %q, want the already-latest note", res)
	}
	if got := readFile(t, filepath.Join(binDir, "sing-box")); !strings.Contains(got, "1.14.9") {
		t.Fatalf("sing-box binary = %q, must be untouched", got)
	}
	if len(ctl.restarts) != 0 {
		t.Fatalf("restarts = %v, want none when nothing was upgraded", ctl.restarts)
	}
}

// The sing-box latest check fails: UpgradeSingBox reports the
// binary unchanged and restarts nothing (fail-soft, like Apply).
func TestUpgradeSingBoxSoftFailureKeepsBinary(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHubWithSingBox(t, tarball, checksums, name, "", nil)
	binDir, backupDir := testUpdaterEnv(t)
	writeSingBoxBin(t, binDir, "1.14.7")
	u, ctl, _, _ := newTestUpdater(t, srv, binDir, backupDir, nil)
	res, err := u.UpgradeSingBox(context.Background())
	if err != nil {
		t.Fatalf("UpgradeSingBox must not fail when the sing-box check fails: %v", err)
	}
	if !strings.Contains(res, "sing-box 仍为 1.14.7") {
		t.Fatalf("UpgradeSingBox result = %q, want the unchanged note", res)
	}
	if got := readFile(t, filepath.Join(binDir, "sing-box")); !strings.Contains(got, "1.14.7") {
		t.Fatalf("sing-box binary = %q, must be untouched", got)
	}
	if len(ctl.restarts) != 0 {
		t.Fatalf("restarts = %v, want none on a soft failure", ctl.restarts)
	}
}

// A newer sing-box is installed, but the post-upgrade health
// check fails: the old binary is restored, the gateway restarts
// on it, and the operator is notified exactly once.
func TestUpgradeSingBoxRollsBackOnHealthFailure(t *testing.T) {
	tarball, checksums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	singBoxTarball := makeSingBoxTarball(t, "1.14.9")
	srv := fakeGitHubWithSingBox(t, tarball, checksums, name, "1.14.9", singBoxTarball)
	binDir, backupDir := testUpdaterEnv(t)
	writeSingBoxBin(t, binDir, "1.14.7")
	calls := 0
	healthy := func() error {
		calls++
		if calls <= 2 {
			return fmt.Errorf("DoT :853 unreachable")
		}
		return nil
	}
	u, _, notified, _ := newTestUpdater(t, srv, binDir, backupDir, healthy)
	res, err := u.UpgradeSingBox(context.Background())
	if err == nil {
		t.Fatal("UpgradeSingBox with a failing health check must fail")
	}
	if !strings.Contains(res, "已回退旧版") {
		t.Fatalf("UpgradeSingBox result = %q, want a rollback note", res)
	}
	if got := readFile(t, filepath.Join(binDir, "sing-box")); !strings.Contains(got, "1.14.7") {
		t.Fatalf("sing-box = %q after rollback, want the 1.14.7 binary back", got)
	}
	if len(*notified) != 1 {
		t.Fatalf("notified %d times, want exactly once: %v", len(*notified), *notified)
	}
}
