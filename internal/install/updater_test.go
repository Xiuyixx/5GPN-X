package install

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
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

	"github.com/Xiuyixx/5GPN-X/internal/manage"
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

func mihomoScript(ver string) string {
	return "#!/bin/sh\n[ \"$1\" = -v ] || exit 2\necho 'Mihomo Meta v" + ver + " linux'\n"
}

func testMihomoRelease(t *testing.T, arch, version, digest string) *githubRelease {
	t.Helper()
	if arch == "amd64" {
		arch = "amd64-compatible"
	}
	name := "mihomo-linux-" + arch + "-v" + version + ".gz"
	url := "https://github.com/MetaCubeX/mihomo/releases/download/v" + version + "/" + name
	var rel githubRelease
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{"tag_name":"v%s","assets":[{"name":%q,"browser_download_url":%q,"digest":%q}]}`, version, name, url, digest)), &rel); err != nil {
		t.Fatal(err)
	}
	return &rel
}

func TestSelectMihomoRelease(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		digest := "sha256:" + strings.Repeat("ab", 32)
		for _, ver := range []string{"1.19.35", "1.19.36", "1.20.0"} {
			rel := testMihomoRelease(t, arch, ver, digest)
			got, err := selectMihomoRelease(rel, arch)
			if err != nil || got.version != ver || got.url != rel.Assets[0].BrowserDownloadURL || got.digest != digest {
				t.Fatalf("%s %s: %+v %v", arch, ver, got, err)
			}
		}
		for _, bad := range []string{"1.19.34", "1.20", "1.20.0-beta", "v1.20.0"} {
			if _, err := selectMihomoRelease(testMihomoRelease(t, arch, bad, digest), arch); err == nil {
				t.Fatalf("accepted %q", bad)
			}
		}
		for _, bad := range []string{"", "sha256:abc", strings.Repeat("a", 64), "sha256:" + strings.Repeat("z", 64)} {
			if _, err := selectMihomoRelease(testMihomoRelease(t, arch, "1.19.36", bad), arch); err == nil {
				t.Fatalf("accepted digest %q", bad)
			}
		}
		rel := testMihomoRelease(t, arch, "1.19.36", digest)
		rel.Assets[0].BrowserDownloadURL = "https://example.invalid/mihomo.gz"
		if _, err := selectMihomoRelease(rel, arch); err == nil {
			t.Fatal("accepted unofficial URL")
		}
	}
}

type mihomoTestTransport struct {
	host      string
	rel       *githubRelease
	archive   []byte
	downloads int
}

func (tr *mihomoTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	switch {
	case r.URL.String() == tr.host+"/repos/MetaCubeX/mihomo/releases/latest":
		body, _ = json.Marshal(tr.rel)
	case r.URL.String() == tr.rel.Assets[0].BrowserDownloadURL:
		tr.downloads++
		body = tr.archive
	case strings.HasPrefix(r.URL.String(), tr.host+"/"):
		return http.DefaultTransport.RoundTrip(r)
	default:
		return nil, fmt.Errorf("unexpected URL %s", r.URL)
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
}

type mihomoTestCtl struct {
	*fakeUpdaterSystemctl
	failStatus bool
}

func (c *mihomoTestCtl) Status(ctx context.Context, unit string) string {
	if unit == MihomoUnitName("off") || (c.failStatus && len(c.restarts) == 1) {
		return "inactive"
	}
	return c.fakeUpdaterSystemctl.Status(ctx, unit)
}

func mihomoTestEnv(t *testing.T) (*Updater, *mihomoTestCtl, *mihomoTestTransport, *[]string) {
	t.Helper()
	tarball, sums, name := makeReleaseTarball(t, "new-go\n", "new-ctl\n")
	srv := fakeGitHub(t, tarball, sums, name)
	bin, backup := testUpdaterEnv(t)
	u, fake, notices, _ := newTestUpdater(t, srv, bin, backup, nil)
	if err := os.WriteFile(filepath.Join(bin, "mihomo"), []byte(mihomoScript("1.19.35")), 0755); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := io.WriteString(gz, mihomoScript("1.19.36")); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	tr := &mihomoTestTransport{host: srv.URL, rel: testMihomoRelease(t, runtime.GOARCH, "1.19.36", fmt.Sprintf("sha256:%x", sha256.Sum256(buf.Bytes()))), archive: buf.Bytes()}
	u.cfg.HTTPClient = &http.Client{Transport: tr}
	ctl := &mihomoTestCtl{fakeUpdaterSystemctl: fake}
	u.cfg.Systemctl = ctl
	return u, ctl, tr, notices
}

// A real loopback greeting verifies method selection, not just TCP availability.
func addTestMihomoNode(t *testing.T, u *Updater, name string, reject bool) *atomic.Int32 {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if err := os.MkdirAll(u.cfg.MihomoConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	conf := fmt.Sprintf(`{"socks-port":%d}`, ln.Addr().(*net.TCPAddr).Port)
	if err := os.WriteFile(filepath.Join(u.cfg.MihomoConfigDir, name+".yaml"), []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	var probes atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(time.Second))
			var greeting [3]byte
			if _, err := io.ReadFull(c, greeting[:]); err == nil && greeting == [3]byte{5, 1, 0} {
				probes.Add(1)
				method := byte(0)
				if reject {
					data, _ := os.ReadFile(filepath.Join(u.cfg.BinDir, "mihomo"))
					if strings.Contains(string(data), "1.19.36") {
						method = 255
					}
				}
				c.Write([]byte{5, method})
			}
			c.Close()
		}
	}()
	return &probes
}

func TestUpgradeMihomo(t *testing.T) {
	u, ctl, tr, notices := mihomoTestEnv(t)
	on := addTestMihomoNode(t, u, "smart", false)
	two := addTestMihomoNode(t, u, "z", false)
	off := addTestMihomoNode(t, u, "off", false)
	var m manage.Manager
	m.SetUpdater(u)
	msg, err := m.UpgradeMihomo(context.Background())
	if err != nil || !strings.Contains(msg, "已升到 1.19.36") {
		t.Fatalf("%s: %v", msg, err)
	}
	if got := readFile(t, u.backupPath("mihomo", "1.19.35")); got != mihomoScript("1.19.35") {
		t.Fatal(got)
	}
	if got := readFile(t, filepath.Join(u.cfg.BinDir, "mihomo")); got != mihomoScript("1.19.36") {
		t.Fatal(got)
	}
	if msg, err = m.UpgradeMihomo(context.Background()); err != nil || !strings.Contains(msg, "已是最新") {
		t.Fatalf("%s: %v", msg, err)
	}
	if strings.Join(ctl.restarts, ",") != "5gpn-mihomo@smart.service,5gpn-mihomo@z.service" || tr.downloads != 1 || on.Load() != 1 || two.Load() != 1 || off.Load() != 0 || len(*notices) != 0 {
		t.Fatalf("restarts=%v downloads=%d probes=%d/%d/%d notices=%v", ctl.restarts, tr.downloads, on.Load(), two.Load(), off.Load(), *notices)
	}
}

func TestMihomoFailureBeforeSwap(t *testing.T) {
	for _, mode := range []string{"digest", "pinned", "version", "api"} {
		t.Run(mode, func(t *testing.T) {
			u, ctl, tr, _ := mihomoTestEnv(t)
			addTestMihomoNode(t, u, "smart", false)
			switch mode {
			case "digest":
				tr.archive[0] ^= 1
			case "pinned":
				tr.rel = testMihomoRelease(t, runtime.GOARCH, "1.19.35", tr.rel.Assets[0].Digest)
				if err := os.WriteFile(filepath.Join(u.cfg.BinDir, "mihomo"), []byte(mihomoScript("1.19.34")), 0755); err != nil {
					t.Fatal(err)
				}
			case "version":
				tr.rel = testMihomoRelease(t, runtime.GOARCH, "1.19.37", tr.rel.Assets[0].Digest)
			case "api":
				u.cfg.HTTPClient = &http.Client{}
			}
			old := readFile(t, filepath.Join(u.cfg.BinDir, "mihomo"))
			if _, err := u.UpgradeMihomo(context.Background()); err == nil || len(ctl.restarts) != 0 {
				t.Fatalf("%v %v", err, ctl.restarts)
			}
			if msg, err := u.Apply(context.Background(), ""); err != nil || !strings.Contains(msg, "mihomo 未更新") {
				t.Fatalf("%s %v", msg, err)
			}
			if strings.Join(ctl.restarts, ",") != UnitGateway+","+UnitTgBot || readFile(t, filepath.Join(u.cfg.BinDir, "mihomo")) != old {
				t.Fatalf("unexpected swap/restarts: %v", ctl.restarts)
			}
		})
	}
}

func TestMihomoRollback(t *testing.T) {
	for _, mode := range []string{"status", "socks", "joint-socks", "joint-version"} {
		t.Run(mode, func(t *testing.T) {
			u, ctl, _, notices := mihomoTestEnv(t)
			ctl.failStatus = mode == "status"
			probes := addTestMihomoNode(t, u, "a", strings.HasSuffix(mode, "socks"))
			off := addTestMihomoNode(t, u, "off", false)
			unit := MihomoUnitName("a")
			want := unit + "," + unit
			var msg string
			var err error
			if strings.HasPrefix(mode, "joint") {
				if mode == "joint-version" {
					u.cfg.VersionOf = func(context.Context, string) (string, error) { return "1.3.0", nil }
					want = unit + "," + UnitGateway + "," + unit
				}
				want += "," + UnitGateway
				msg, err = u.Apply(context.Background(), "")
			} else {
				msg, err = u.UpgradeMihomo(context.Background())
			}
			if err == nil || !strings.Contains(msg, "已回退") || len(*notices) != 1 || strings.Join(ctl.restarts, ",") != want || probes.Load() < 2 || off.Load() != 0 {
				t.Fatalf("%s: %v restarts=%v probes=%d notices=%v", msg, err, ctl.restarts, probes.Load(), *notices)
			}
			for name, old := range map[string]string{"mihomo": mihomoScript("1.19.35"), "5gpn-go": "old-go\n", "5gpn-ctl": "old-ctl\n"} {
				if got := readFile(t, filepath.Join(u.cfg.BinDir, name)); got != old {
					t.Fatalf("%s=%q", name, got)
				}
			}
		})
	}
}

func TestApplyMihomoSuccess(t *testing.T) {
	u, ctl, _, _ := mihomoTestEnv(t)
	addTestMihomoNode(t, u, "a", false)
	msg, err := u.Apply(context.Background(), "")
	if err != nil || !strings.Contains(msg, "mihomo 已升到 1.19.36") || strings.Join(ctl.restarts, ",") != MihomoUnitName("a")+","+UnitGateway+","+UnitTgBot {
		t.Fatalf("%s %v %v", msg, err, ctl.restarts)
	}
}
