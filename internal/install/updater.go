package install

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/service"
	"github.com/Xiuyixx/5GPN-X/internal/updatectx"
	"github.com/Xiuyixx/5GPN-X/internal/version"
)

// Self-update backend (P7): the manage.Updater implementation
// behind Manager.CheckUpdate / ApplyUpdate / Rollback.
//
// Release layout (defined here — no release pipeline exists yet:
// 1.2.0 was deployed from a bundle, never a GitHub Release, so P9
// must publish releases in this shape before self-update can run
// against a real tag):
//
//	Tag:    v<semver> (e.g. v1.3.0)
//	Asset:  5gpn-x-<semver>-linux-<arch>.tar.gz
//	        (amd64/arm64; contains 5gpn-go and 5gpn-ctl at the top
//	        level, nothing else)
//	Asset:  5gpn-x-<semver>-checksums.txt
//	        (sha256sum format: "<hex>  <asset-name>")
//
// Apply downloads the asset, verifies its SHA256 against the
// checksums file, backs up the running binaries, swaps them in,
// restarts 5gpn-go.service and health-checks it. A failed health
// check restores the backed-up binaries, restarts again, and
// notifies exactly once — the operator never has to notice the
// failure themselves, and never gets the same failure twice.
//
// The backend never touches the configuration: only the two
// binaries move. Backups live in BackupDir as
// 5gpn-go.<version> / 5gpn-ctl.<version> (version without the
// leading v); Versions lists them newest first.
type UpdaterConfig struct {
	// Repo is "owner/name". Default Xiuyixx/5GPN-X.
	Repo string
	// APIBase is the GitHub API root. Default
	// https://api.github.com (overridden in tests).
	APIBase string
	// CurrentVersion is the running version ("1.3.0", no leading
	// v). Default version.Version.
	CurrentVersion string
	// BinDir holds 5gpn-go and 5gpn-ctl. Default /opt/5gpn/bin.
	BinDir string
	// BackupDir holds the per-version binary backups. Default
	// /var/backups/5gpn.
	BackupDir string
	// HTTPClient talks to api.github.com and the download host.
	// Default http.DefaultClient with a 60s timeout. The 60s
	// timeout bounds the GitHub API fetch; asset downloads use
	// a copy with the generous downloadTimeout instead
	// (downloadClient).
	HTTPClient *http.Client
	// Systemctl restarts the gateway and answers is-active. Nil
	// means the real systemctl.
	Systemctl service.Systemctl
	// Notify sends one consume-once notice (Bot alert / log).
	// Nil silences it. It is called at most once per Apply /
	// Rollback, and only on the rollback path.
	Notify func(msg string)
	// HealthCheck verifies the gateway after a (re)start. Nil
	// means the default (is-active + TCP dial 127.0.0.1:853).
	HealthCheck func(ctx context.Context) error
	// VersionOf runs a binary's `version` subcommand and returns
	// the version it reports ("1.2.5", no leading v). Nil means
	// the real exec of <binary> version. Overridden in tests
	// (the test tarballs hold text stubs, not executables).
	VersionOf func(ctx context.Context, binary string) (string, error)
	// HealthTimeout bounds the post-restart health poll. Default
	// 30s.
	HealthTimeout time.Duration
	// UpdateNotifyPath is where Apply writes the update-complete
	// marker (version and optional panel IDs) after a successful update,
	// so the restarted Bot can tell the admins the new version.
	// "" means /var/lib/5gpn/update-notify.json. The Bot reads
	// and deletes it on startup; without it the Bot would die
	// mid-update and the user would never see the result.
	UpdateNotifyPath string
	// LockPath is the cross-process update lock file (flock).
	// "" means /var/lib/5gpn/update.lock. Two Apply calls — or a
	// Bot Apply and a CLI Install/Upgrade — must never interleave:
	// they would clobber each other's backups and swaps.
	LockPath string
}

// Updater is the manage.Updater backend.
type Updater struct {
	cfg UpdaterConfig
}

var _ manage.Updater = (*Updater)(nil)

// NewUpdater builds the self-update backend. Zero fields take the
// production defaults above.
func NewUpdater(cfg UpdaterConfig) *Updater {
	if cfg.Repo == "" {
		cfg.Repo = "Xiuyixx/5GPN-X"
	}
	if cfg.APIBase == "" {
		cfg.APIBase = "https://api.github.com"
	}
	if cfg.CurrentVersion == "" {
		cfg.CurrentVersion = version.Version
	}
	if cfg.BinDir == "" {
		cfg.BinDir = "/opt/5gpn/bin"
	}
	if cfg.BackupDir == "" {
		cfg.BackupDir = "/var/backups/5gpn"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 60 * time.Second}
	}
	if cfg.HealthTimeout <= 0 {
		cfg.HealthTimeout = 30 * time.Second
	}
	return &Updater{cfg: cfg}
}

func (u *Updater) httpClient() *http.Client { return u.cfg.HTTPClient }

// updateMu serialises Apply / Rollback / Install / Upgrade inside
// this process. It is only half the guard: the Bot (5gpn-go) and
// the CLI (5gpn-ctl) are different processes, so the flock on the
// lock file (acquireUpdateLock) excludes those too.
var updateMu sync.Mutex

// acquireUpdateLock takes the in-process mutex, then best-effort
// takes an exclusive non-blocking flock on lockPath. The returned
// release func undoes both. When the lock file cannot even be
// opened (its directory does not exist or is not writable), the
// flock is skipped with a log line and only the in-process mutex
// guards the operation. When another process already holds the
// flock, it returns an error: a second update must not start.
func acquireUpdateLock(lockPath string) (func(), error) {
	// Fail fast when another update holds the in-process mutex:
	// an update that queued behind a running one would install
	// over the just-installed binaries (and H3 would then refuse
	// to overwrite the rollback backup, reporting a confusing
	// backup error instead of "already in progress").
	if !updateMu.TryLock() {
		return nil, fmt.Errorf("another update is already in progress (in-process)")
	}
	releaseMu := func() { updateMu.Unlock() }
	if lockPath == "" {
		return releaseMu, nil
	}
	// The state dir may not exist yet on a fresh install (it is
	// created later by the runtime-dir setup); create the lock
	// file's parent so the flock is real, not a fallback.
	// Best-effort: a failure falls through to the in-process
	// mutex below.
	_ = os.MkdirAll(filepath.Dir(lockPath), 0o755)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		log.Printf("update: cannot open lock file %s (continuing with in-process lock only): %v", lockPath, err)
		return releaseMu, nil
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		releaseMu()
		return nil, fmt.Errorf("another update is already in progress (lock %s): %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
		releaseMu()
	}, nil
}

// lockPath is the flock file for this updater.
func (u *Updater) lockPath() string {
	if u.cfg.LockPath != "" {
		return u.cfg.LockPath
	}
	return "/var/lib/5gpn/update.lock"
}

// releaseTagRe is the only tag shape fetchRelease accepts: an
// optional leading v and exactly three numeric components. A tag
// is interpolated into the GitHub API URL, so anything else is
// rejected before use instead of being sent to the API.
var releaseTagRe = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)

// maxDownloadBytes caps a single asset download (L4): a release
// tarball is ~8 MB, so 64 MiB is several times the expected size
// and a runaway / malicious response cannot fill the disk.
const maxDownloadBytes = 64 << 20

// maxBinaryBytes caps one extracted binary (L4): the binaries are
// ~8 MB each; 64 MiB per file and twice that in total leave ample
// headroom while bounding a malicious tarball.
const maxBinaryBytes = 64 << 20

// downloadTimeout bounds one asset download (tarball or
// checksums). The shared client caps the whole request at 60s,
// which a slow link to the release host trips on the ~8 MB
// tarball — 1.2.14 failed in the Bot with "context deadline
// exceeded (Client.Timeout or context cancellation while
// reading body)". 10 minutes is ample for an 8 MB asset and
// still bounds a stalled download; the 64 MiB size cap is the
// other guard. The GitHub API fetch keeps the short shared
// timeout (fetchRelease).
const downloadTimeout = 10 * time.Minute

// downloadAttempts is how many times download() tries a
// transient failure (network error, timeout, 5xx/429) before
// giving up. A 4xx response, an oversize body, or a cancelled
// context fails on the first attempt; a checksum mismatch is
// not a download error and is never retried.
const downloadAttempts = 3

// downloadBackoff is the pause between download attempts.
const downloadBackoff = 2 * time.Second

// singBoxRepo is the upstream sing-box repository whose latest
// release the Bot's self-update auto-upgrades to on every update
// click (1.2.17; user decision 2026-12-05). Fresh installs keep
// the pinned version (process.Version) — only updates auto-upgrade.
const singBoxRepo = "SagerNet/sing-box"

// singBoxDownloadTimeout bounds one sing-box tarball download.
// The tarball is ~30 MB; on the server's slow uplink (~34 KB/s)
// that takes ~15 minutes, so the 10-minute asset timeout would
// cut it off. 30 minutes covers the worst case with headroom.
// The download is a single attempt (no retries): each attempt
// restarts from zero, so retrying a timed-out 30 MB download
// would only burn more time. A failure is fail-soft — the
// 5GPN-X update still succeeds and the next update retries.
const singBoxDownloadTimeout = 30 * time.Minute

func (u *Updater) systemctl() service.Systemctl {
	if u.cfg.Systemctl != nil {
		return u.cfg.Systemctl
	}
	return service.RealSystemctl{}
}

func (u *Updater) healthCheck(ctx context.Context) error {
	if u.cfg.HealthCheck != nil {
		return u.cfg.HealthCheck(ctx)
	}
	ctl := u.systemctl()
	if !service.IsActive(ctx, ctl, "5gpn-go.service") {
		return fmt.Errorf("5gpn-go.service is not active after update")
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", "127.0.0.1:853")
	if err != nil {
		return fmt.Errorf("DoT :853 unreachable after update: %w", err)
	}
	conn.Close()
	return nil
}

// waitHealthy polls the health check until it passes or the
// timeout expires.
func (u *Updater) waitHealthy(ctx context.Context) error {
	deadline := time.Now().Add(u.cfg.HealthTimeout)
	var last error
	for {
		if err := u.healthCheck(ctx); err == nil {
			return nil
		} else {
			last = err
		}
		if time.Now().After(deadline) {
			return last
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// githubRelease is the subset of the GitHub release API we read.
type githubRelease struct {
	TagName string `json:"tag_name"`
	Body    string `json:"body"`
	Assets  []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func (u *Updater) fetchRelease(ctx context.Context, tag string) (*githubRelease, error) {
	if tag != "" && !releaseTagRe.MatchString(tag) {
		return nil, fmt.Errorf("invalid release tag %q (want vX.Y.Z)", tag)
	}
	url := u.cfg.APIBase + "/repos/" + u.cfg.Repo + "/releases/latest"
	if tag != "" {
		url = u.cfg.APIBase + "/repos/" + u.cfg.Repo + "/releases/tags/" + tag
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "5gpn-x-updater")
	resp, err := u.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub releases API: %s", resp.Status)
	}
	var rel githubRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, err
	}
	if rel.TagName == "" {
		return nil, fmt.Errorf("GitHub release has no tag")
	}
	return &rel, nil
}

// fetchSingBoxLatest asks GitHub for the latest sing-box release
// and returns its version (without the leading "v") and the
// browser download URL of the tarball for this host's arch. The
// URL comes from the release's own asset list, so a test server
// can serve the tarball from anywhere.
func (u *Updater) fetchSingBoxLatest(ctx context.Context) (string, string, error) {
	url := u.cfg.APIBase + "/repos/" + singBoxRepo + "/releases/latest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "5gpn-x-updater")
	resp, err := u.httpClient().Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("GitHub sing-box releases API: %s", resp.Status)
	}
	var rel githubRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return "", "", err
	}
	ver := strings.TrimPrefix(rel.TagName, "v")
	if _, err := parseVersion(ver); err != nil {
		return "", "", fmt.Errorf("sing-box latest tag %q is not a version: %w", rel.TagName, err)
	}
	want := "sing-box-" + ver + "-linux-" + runtime.GOARCH + ".tar.gz"
	for _, a := range rel.Assets {
		if a.Name == want {
			return ver, a.BrowserDownloadURL, nil
		}
	}
	return "", "", fmt.Errorf("sing-box release %s has no %s asset", rel.TagName, want)
}

// singBoxResult is the outcome of one sing-box auto-upgrade
// attempt. Upgraded is false when the installed version is
// already the latest, or when the upgrade failed (fail-soft).
// Backup is the pre-upgrade binary's backup path, "" when
// nothing was swapped — Apply restores it if the post-update
// health check fails. Note is the one-line summary for the
// update message; the full error goes to the log, not the note.
type singBoxResult struct {
	upgraded bool
	version  string // installed version after the attempt ("" if none)
	note     string
	backup   string
}

func singBoxDisplayVersion(v string) string {
	if v == "" {
		return "未安装"
	}
	return v
}

// singBoxDownloader downloads a sing-box tarball in a single
// attempt with the long sing-box timeout. It adapts downloadTo
// to the process.Downloader shape (ctx, url, dest).
func (u *Updater) singBoxDownloader() process.Downloader {
	client := *u.httpClient()
	client.Timeout = singBoxDownloadTimeout
	return func(ctx context.Context, url, dest string) error {
		err, _ := downloadTo(ctx, url, dest, &client)
		return err
	}
}

// upgradeSingBox upgrades the sing-box binary to the latest
// upstream release, if one is newer than the installed binary.
// It never fails the update: any failure is logged and reported
// in the result, and the caller proceeds with the installed
// sing-box. The swap happens before the gateway restart, so the
// restarted gateway's bridges run the new binary.
func (u *Updater) upgradeSingBox(ctx context.Context) singBoxResult {
	dest := filepath.Join(u.cfg.BinDir, "sing-box")
	current, err := process.InstalledVersion(ctx, dest)
	if err != nil {
		// No readable binary (missing or broken): install the
		// latest from scratch instead of skipping.
		log.Printf("update: sing-box version check failed (%v); installing latest", err)
		current = ""
	}
	latest, tarballURL, err := u.fetchSingBoxLatest(ctx)
	if err != nil {
		log.Printf("update: sing-box latest check failed: %v", err)
		return singBoxResult{version: current, note: "sing-box 仍为 " + singBoxDisplayVersion(current) + "（最新版查询失败）"}
	}
	if current != "" {
		cmp, err := compareVersions(latest, current)
		if err != nil {
			log.Printf("update: sing-box version compare failed (%s vs %s): %v", latest, current, err)
			return singBoxResult{version: current, note: "sing-box 仍为 " + current + "（版本比较失败）"}
		}
		if cmp <= 0 {
			return singBoxResult{version: current, note: "sing-box 已是最新 " + current}
		}
	}
	// Back up the running binary first: if the post-update health
	// check fails, Apply restores it along with the 5GPN-X pair.
	var backup string
	if current != "" {
		backup = u.backupPath("sing-box", current)
		if err := u.backupBinary(dest, backup); err != nil {
			log.Printf("update: sing-box backup failed: %v", err)
			return singBoxResult{version: current, note: "sing-box 仍为 " + current + "（备份失败）", backup: backup}
		}
	}
	updatectx.Report(ctx, "正在下载并安装 sing-box")
	if err := process.InstallVersion(ctx, latest, runtime.GOARCH, dest, u.singBoxDownloader(), tarballURL); err != nil {
		log.Printf("update: sing-box auto-upgrade to %s failed: %v", latest, err)
		return singBoxResult{version: current, note: "sing-box 仍为 " + singBoxDisplayVersion(current) + "（自动升级失败）", backup: backup}
	}
	return singBoxResult{upgraded: true, version: latest, note: "sing-box 已升到 " + latest, backup: backup}
}

// compareVersions compares two "v1.2.3" / "1.2.3" versions
// numerically (extra components compare as 0). -1 / 0 / +1.
func compareVersions(a, b string) (int, error) {
	pa, err := parseVersion(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseVersion(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1, nil
			}
			return 1, nil
		}
	}
	return 0, nil
}

func parseVersion(v string) ([3]int, error) {
	var out [3]int
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	parts := strings.Split(v, ".")
	if len(parts) > 3 {
		return out, fmt.Errorf("invalid version %q", v)
	}
	for i, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 0 {
			return out, fmt.Errorf("invalid version %q", v)
		}
		out[i] = n
	}
	return out, nil
}

// HasUpdate reports whether a newer release exists.
func (u *Updater) HasUpdate(ctx context.Context) (bool, *manage.Release, error) {
	rel, err := u.fetchRelease(ctx, "")
	if err != nil {
		return false, nil, err
	}
	cmp, err := compareVersions(rel.TagName, u.cfg.CurrentVersion)
	if err != nil {
		return false, nil, err
	}
	return cmp > 0, &manage.Release{Tag: rel.TagName, Notes: rel.Body}, nil
}

// assetNames returns the expected tarball + checksums names for a
// release tag.
func assetNames(tag string) (tarball, checksums string) {
	ver := strings.TrimPrefix(tag, "v")
	return fmt.Sprintf("5gpn-x-%s-linux-%s.tar.gz", ver, runtime.GOARCH),
		fmt.Sprintf("5gpn-x-%s-checksums.txt", ver)
}

// downloadClient is the HTTP client for asset downloads: the
// shared client with the generous download timeout. The GitHub
// API fetch keeps the short shared timeout.
func (u *Updater) downloadClient() *http.Client {
	c := *u.httpClient()
	c.Timeout = downloadTimeout
	return &c
}

// download fetches a URL into dir and returns the file path.
// Transient failures (network error, client timeout, 5xx/429)
// are retried up to downloadAttempts times with a short
// backoff; a 4xx response, an oversize body, or a cancelled
// context fails immediately.
func (u *Updater) download(ctx context.Context, url, dir, name string) (string, error) {
	var lastErr error
	for attempt := 1; attempt <= downloadAttempts; attempt++ {
		path, err, retryable := u.downloadOnce(ctx, url, dir, name)
		if err == nil {
			return path, nil
		}
		if !retryable {
			return "", err
		}
		lastErr = err
		if attempt == downloadAttempts {
			break
		}
		log.Printf("update: download %s failed (attempt %d/%d): %v; retrying in %s", url, attempt, downloadAttempts, err, downloadBackoff)
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(downloadBackoff):
		}
	}
	return "", fmt.Errorf("download %s failed after %d attempts: %w", url, downloadAttempts, lastErr)
}

// downloadOnce performs a single download attempt. The bool
// reports whether the failure is transient (network error,
// client timeout, 5xx/429) and worth retrying. A 4xx response,
// an oversize body, a local file error, or a cancelled context
// is not retryable.
func (u *Updater) downloadOnce(ctx context.Context, url, dir, name string) (string, error, bool) {
	path := filepath.Join(dir, name)
	if err, retryable := downloadTo(ctx, url, path, u.downloadClient()); err != nil {
		return "", err, retryable
	}
	return path, nil, false
}

// downloadTo performs one GET to dest with client, capped at
// maxDownloadBytes. The bool reports whether the failure is
// transient (network error, client timeout, 5xx/429) and worth
// retrying. A 4xx response, an oversize body, a local file error,
// or a cancelled context is not retryable. Shared by downloadOnce
// (the 5GPN-X asset path, 10-minute client, retried) and the
// sing-box auto-upgrade (single attempt, 30-minute client).
func downloadTo(ctx context.Context, url, dest string, client *http.Client) (error, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err, false
	}
	req.Header.Set("User-Agent", "5gpn-x-updater")
	resp, err := client.Do(req)
	if err != nil {
		// A dead caller context means the update itself was
		// cancelled: retrying would fail the same way. Any
		// other transport error (including the download
		// client's own timeout) is transient.
		return err, ctx.Err() == nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		retryable := resp.StatusCode == http.StatusTooManyRequests ||
			(resp.StatusCode >= 500 && resp.StatusCode < 600)
		return fmt.Errorf("download %s: %s", url, resp.Status), retryable
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err, false
	}
	// Cap the download: a response larger than maxDownloadBytes
	// aborts instead of filling the disk (the release tarball is
	// ~8 MB, the sing-box tarball ~30 MB; the checksums file is a
	// few hundred bytes).
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxDownloadBytes+1))
	if err != nil {
		f.Close()
		_ = os.Remove(dest)
		return err, ctx.Err() == nil
	}
	if n > maxDownloadBytes {
		f.Close()
		_ = os.Remove(dest)
		return fmt.Errorf("download %s exceeds %d bytes", url, maxDownloadBytes), false
	}
	return f.Close(), false
}

// verifyChecksum checks file against the sha256sum-format
// checksums content (one "<hex>  <name>" line per asset).
func verifyChecksum(file, checksums, name string) error {
	data, err := os.ReadFile(checksums)
	if err != nil {
		return err
	}
	var want string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == name {
			want = fields[0]
			break
		}
	}
	if want == "" {
		return fmt.Errorf("checksums file has no entry for %s", name)
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != strings.ToLower(want) {
		return fmt.Errorf("SHA256 mismatch for %s: got %s, want %s", name, got, want)
	}
	return nil
}

// extractBinaries unpacks a tar.gz into dir, accepting only the
// top-level 5gpn-go and 5gpn-ctl entries (no subdirectories, no
// absolute paths, no symlinks — a release tarball must not write
// outside its directory).
func extractBinaries(tarball, dir string) (map[string]string, error) {
	f, err := os.Open(tarball)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	seen := map[string]bool{}
	var total int64
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		name := filepath.Clean(hdr.Name)
		if name != "5gpn-go" && name != "5gpn-ctl" {
			continue
		}
		if seen[name] {
			return nil, fmt.Errorf("tarball has duplicate entry %s", name)
		}
		seen[name] = true
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("tarball entry %s is not a regular file", name)
		}
		path := filepath.Join(dir, name)
		dst, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return nil, err
		}
		// Cap each binary and the total: a tarball that expands
		// far beyond the ~8 MB binaries is rejected instead of
		// filling the disk (the header size is not trusted).
		n, err := io.Copy(dst, io.LimitReader(tr, maxBinaryBytes+1))
		if err != nil {
			dst.Close()
			return nil, err
		}
		if err := dst.Close(); err != nil {
			return nil, err
		}
		if n > maxBinaryBytes {
			_ = os.Remove(path)
			return nil, fmt.Errorf("tarball entry %s exceeds %d bytes", name, maxBinaryBytes)
		}
		total += n
		if total > 2*maxBinaryBytes {
			_ = os.Remove(path)
			return nil, fmt.Errorf("tarball total exceeds %d bytes", 2*maxBinaryBytes)
		}
		out[name] = path
	}
	if len(out) != 2 {
		return nil, fmt.Errorf("tarball must contain 5gpn-go and 5gpn-ctl, got %v", out)
	}
	return out, nil
}

// backupPath is where one binary's backup for a version lives.
func (u *Updater) backupPath(binary, ver string) string {
	return filepath.Join(u.cfg.BackupDir, binary+"."+strings.TrimPrefix(ver, "v"))
}

// swapJournal records a binary swap in progress, so a process
// killed mid-swap can be recovered by the next Apply: the journal
// names the target tag, the version the binaries came from, and
// which binaries were backed up and swapped. It lives in BackupDir
// next to the backups it describes, and is deleted on success.
type swapJournal struct {
	Tag      string   `json:"tag"`
	FromVer  string   `json:"from_ver"`
	BackedUp []string `json:"backed_up"`
	Swapped  []string `json:"swapped"`
}

// swapJournalPath is where the in-progress swap journal lives.
func (u *Updater) swapJournalPath() string {
	return filepath.Join(u.cfg.BackupDir, "swap-journal.json")
}

func writeSwapJournal(path string, j swapJournal) error {
	data, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o644)
}

// recoverSwapJournal restores the binaries a previous Apply left
// half-swapped (a kill between the two renames), deletes the
// journal, and reports whether anything was actually restored.
// Binaries that were backed up but never swapped need no restore:
// the live binary is still the old one. A journal with nothing
// swapped is just cleaned up. Best-effort on the restore is NOT
// enough here: proceeding with a half-swapped BinDir would install
// the new release over a corrupt pair, so a failed restore is an
// error and the journal is left for the operator.
func (u *Updater) recoverSwapJournal(ctx context.Context) (bool, error) {
	_ = ctx
	path := u.swapJournalPath()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	var j swapJournal
	if err := json.Unmarshal(data, &j); err != nil {
		return false, fmt.Errorf("corrupt swap journal %s: %w", path, err)
	}
	var errs []error
	for _, binary := range j.Swapped {
		backup := u.backupPath(binary, j.FromVer)
		if _, err := os.Stat(backup); err != nil {
			errs = append(errs, fmt.Errorf("no backup for %s: %w", binary, err))
			continue
		}
		if err := u.restoreOne(backup, filepath.Join(u.cfg.BinDir, binary)); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", binary, err))
		}
	}
	if len(errs) > 0 {
		return false, errors.Join(errs...)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if len(j.Swapped) > 0 {
		log.Printf("update: recovered incomplete swap to %s (restored %v from backups for %s)", j.Tag, j.Swapped, j.FromVer)
		return true, nil
	}
	log.Printf("update: removed stale swap journal (no binaries were swapped)")
	return false, nil
}

// sameFileContent reports whether two files hold identical bytes.
func sameFileContent(a, b string) (bool, error) {
	da, err := os.ReadFile(a)
	if err != nil {
		return false, err
	}
	db, err := os.ReadFile(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(da, db), nil
}

// backupBinary copies the live binary to its backup path. An
// existing backup is only kept when it is byte-identical to the
// live binary (a retry after a restored partial swap). Anything
// else means the backup is the only copy of a different binary —
// overwriting it would destroy the rollback target — so the
// update fails closed and names both files for the operator. A
// failed copy removes the partial backup so a retry is not
// blocked by a corrupt file.
func (u *Updater) backupBinary(current, backup string) error {
	if _, err := os.Stat(backup); err == nil {
		same, err := sameFileContent(backup, current)
		if err != nil {
			return err
		}
		if same {
			return nil
		}
		return fmt.Errorf("backup %s already exists and differs from the live binary %s; refusing to overwrite it (rollback target at risk) — remove it manually after verifying which binary it holds", backup, current)
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := copyFile(current, backup, 0o755); err != nil {
		_ = os.Remove(backup)
		return err
	}
	return nil
}

// restoreOne copies a backed-up binary into BinDir atomically:
// the content goes to a temp file in BinDir first, then a rename
// inside BinDir puts it in place, so a kill mid-copy never leaves
// a truncated live binary. The backup itself is kept.
func (u *Updater) restoreOne(backup, current string) error {
	dir := filepath.Dir(current)
	f, err := os.CreateTemp(dir, ".restore-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	f.Close()
	if err := copyFile(backup, tmp, 0o755); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := rename(tmp, current); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// restoreSwapped restores every binary in swapped from its backup
// for fromVer, continuing past failures and joining the errors so
// one bad restore never abandons the other binary.
func (u *Updater) restoreSwapped(swapped []string, fromVer string) error {
	var errs []error
	for _, binary := range swapped {
		if err := u.restoreOne(u.backupPath(binary, fromVer), filepath.Join(u.cfg.BinDir, binary)); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", binary, err))
		}
	}
	return errors.Join(errs...)
}

// sweepStaleSwapTemps removes temp files a killed swap or restore
// left in BinDir: the legacy <binary>.tmp-<pid> names, the
// .tmp-* names renameFile uses now, and the .restore-* names
// restoreOne uses. Best-effort; a failure to remove one is not
// an update failure.
func (u *Updater) sweepStaleSwapTemps() {
	for _, pattern := range []string{"5gpn-go.tmp-*", "5gpn-ctl.tmp-*", ".tmp-*", ".restore-*"} {
		matches, err := filepath.Glob(filepath.Join(u.cfg.BinDir, pattern))
		if err != nil {
			continue
		}
		for _, m := range matches {
			_ = os.Remove(m)
		}
	}
}

// swapBinaries installs new binaries over BinDir, keeping the old
// ones in BackupDir under the current version. It runs in two
// phases so a failure can never leave a half-swapped pair: first
// BOTH binaries are backed up, then BOTH are swapped. A journal
// in BackupDir records the progress; on success it is deleted, on
// a restore failure it is left for the next Apply to recover.
// On any failure it restores the already-swapped binaries.
func (u *Updater) swapBinaries(newFiles map[string]string, fromVer, tag string) error {
	if err := os.MkdirAll(u.cfg.BackupDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(u.cfg.BinDir, 0o755); err != nil {
		return err
	}
	u.sweepStaleSwapTemps()
	journalPath := u.swapJournalPath()
	journal := swapJournal{Tag: tag, FromVer: fromVer}
	if err := writeSwapJournal(journalPath, journal); err != nil {
		return err
	}
	// Phase 1: back up BOTH binaries before swapping either.
	// A backup-copy failure here leaves nothing swapped, so
	// there is nothing to restore — but the journal is dropped
	// (nothing was swapped) instead of being left stale.
	for _, binary := range []string{"5gpn-go", "5gpn-ctl"} {
		current := filepath.Join(u.cfg.BinDir, binary)
		backup := u.backupPath(binary, fromVer)
		if _, err := os.Stat(current); err == nil {
			if err := u.backupBinary(current, backup); err != nil {
				_ = os.Remove(journalPath)
				return err
			}
			journal.BackedUp = append(journal.BackedUp, binary)
			if err := writeSwapJournal(journalPath, journal); err != nil {
				_ = os.Remove(journalPath)
				return err
			}
		}
	}
	// Phase 2: swap both. A failure restores what already moved;
	// a failed restore keeps the journal so the next Apply can
	// recover the pair instead of installing over it.
	for _, binary := range []string{"5gpn-go", "5gpn-ctl"} {
		current := filepath.Join(u.cfg.BinDir, binary)
		if err := renameFile(newFiles[binary], current); err != nil {
			// Restore the binaries already swapped
			// (journal.Swapped). The current binary never moved:
			// renameFile leaves the destination untouched on
			// failure (a failed copy writes only the temp file).
			if restoreErr := u.restoreSwapped(journal.Swapped, fromVer); restoreErr != nil {
				return fmt.Errorf("swap %s: %w; restore of already-swapped binaries also failed: %v (journal retained at %s)", binary, err, restoreErr, journalPath)
			}
			_ = os.Remove(journalPath)
			return err
		}
		journal.Swapped = append(journal.Swapped, binary)
		if err := writeSwapJournal(journalPath, journal); err != nil {
			// The on-disk journal no longer reflects the swap
			// (it still lists the previous Swapped set): restore
			// what already moved using the in-memory journal,
			// rather than leave a half-swapped pair behind a
			// stale journal.
			if restoreErr := u.restoreSwapped(journal.Swapped, fromVer); restoreErr != nil {
				return fmt.Errorf("swap %s: journal update failed: %v; restore of already-swapped binaries also failed: %v (journal retained at %s)", binary, err, restoreErr, journalPath)
			}
			_ = os.Remove(journalPath)
			return fmt.Errorf("swap %s: journal update failed: %w", binary, err)
		}
	}
	if err := os.Remove(journalPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// restoreBinaries puts the backed-up binaries for ver back into
// BinDir (used on health-check failure and by Rollback). Each
// binary is restored atomically via restoreOne, and a failure on
// one never abandons the other: all errors are joined and
// returned together.
func (u *Updater) restoreBinaries(ver string) error {
	var errs []error
	for _, binary := range []string{"5gpn-go", "5gpn-ctl"} {
		backup := u.backupPath(binary, ver)
		if _, err := os.Stat(backup); err != nil {
			errs = append(errs, fmt.Errorf("no backup for %s %s: %w", binary, ver, err))
			continue
		}
		if err := u.restoreOne(backup, filepath.Join(u.cfg.BinDir, binary)); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", binary, err))
		}
	}
	return errors.Join(errs...)
}

// restartAndCheck restarts the gateway and waits for it to become
// healthy.
func (u *Updater) restartAndCheck(ctx context.Context) error {
	if err := u.systemctl().Restart(ctx, "5gpn-go.service"); err != nil {
		return fmt.Errorf("restart 5gpn-go.service: %w", err)
	}
	return u.waitHealthy(ctx)
}

// versionOf runs <binary> version and returns the version it
// reports ("1.2.5", no leading v). The test seam (cfg.VersionOf)
// overrides the exec.
func (u *Updater) versionOf(ctx context.Context, binary string) (string, error) {
	if u.cfg.VersionOf != nil {
		return u.cfg.VersionOf(ctx, binary)
	}
	out, err := exec.CommandContext(ctx, binary, "version").Output()
	if err != nil {
		return "", err
	}
	// "5gpn-go 1.2.5\n" -> "1.2.5".
	fields := strings.Fields(string(out))
	if len(fields) != 2 {
		return "", fmt.Errorf("unexpected version output %q", string(out))
	}
	return strings.TrimPrefix(fields[1], "v"), nil
}

// checkNewVersion verifies BOTH swapped-in binaries actually
// report the target release version. A health check alone cannot
// catch a mislabelled tag or a stale cached tarball: the gateway
// would come up healthy on the old version while the Bot reports
// "已更新到 vX.Y.Z". Checking only 5gpn-go left 5gpn-ctl
// unverified — a stale ctl would keep serving the old CLI while
// the gateway runs the new one.
func (u *Updater) checkNewVersion(ctx context.Context, tag string) error {
	want := strings.TrimPrefix(tag, "v")
	for _, binary := range []string{"5gpn-go", "5gpn-ctl"} {
		got, err := u.versionOf(ctx, filepath.Join(u.cfg.BinDir, binary))
		if err != nil {
			return fmt.Errorf("new binary %s version check failed: %w", binary, err)
		}
		if got != want {
			return fmt.Errorf("new binary %s reports version %q, want %q", binary, got, want)
		}
	}
	return nil
}

// Apply installs the given release tag ("" = latest) with
// automatic rollback on health-check failure. The returned string
// is the human-readable outcome; on rollback it names both
// versions. Notify fires at most once, only on the rollback path.
func (u *Updater) Apply(ctx context.Context, tag string) (string, error) {
	// Serialize with any other Apply / Rollback / Install /
	// Upgrade in this process or another one (the Bot and the
	// CLI are different processes): two updaters must never
	// interleave their backups and swaps.
	release, err := acquireUpdateLock(u.lockPath())
	if err != nil {
		return "", err
	}
	defer release()
	// A previous Apply killed mid-swap leaves a journal and a
	// half-swapped pair; restore it before installing over it.
	updatectx.Report(ctx, "正在检查更新环境")
	recovered, err := u.recoverSwapJournal(ctx)
	if err != nil {
		return "", fmt.Errorf("recovering incomplete swap: %w", err)
	}
	rel, err := u.fetchRelease(ctx, tag)
	if err != nil {
		return "", err
	}
	// Refuse a target that is not strictly newer: Apply must
	// never downgrade (or reinstall the same version over a
	// half-rolled-back pair). HasUpdate already gates on this,
	// but Apply is also called directly with a tag.
	cmp, err := compareVersions(rel.TagName, u.cfg.CurrentVersion)
	if err != nil {
		return "", err
	}
	if cmp <= 0 {
		return "", fmt.Errorf("release %s is not newer than the current version %s; refusing to install", rel.TagName, u.cfg.CurrentVersion)
	}
	tarballName, checksumsName := assetNames(rel.TagName)
	var assetURL, checksumsURL string
	for _, a := range rel.Assets {
		switch a.Name {
		case tarballName:
			assetURL = a.BrowserDownloadURL
		case checksumsName:
			checksumsURL = a.BrowserDownloadURL
		}
	}
	if assetURL == "" || checksumsURL == "" {
		return "", fmt.Errorf("release %s lacks %s and/or %s", rel.TagName, tarballName, checksumsName)
	}
	work, err := os.MkdirTemp("", "5gpn-update-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	updatectx.Report(ctx, "正在下载更新包和校验文件")
	tarballPath, err := u.download(ctx, assetURL, work, tarballName)
	if err != nil {
		return "", err
	}
	checksumsPath, err := u.download(ctx, checksumsURL, work, checksumsName)
	if err != nil {
		return "", err
	}
	updatectx.Report(ctx, "正在校验更新包的 SHA-256")
	if err := verifyChecksum(tarballPath, checksumsPath, tarballName); err != nil {
		return "", err
	}
	updatectx.Report(ctx, "正在解压更新包")
	newFiles, err := extractBinaries(tarballPath, work)
	if err != nil {
		return "", err
	}
	fromVer := u.cfg.CurrentVersion
	updatectx.Report(ctx, "正在备份并安装新版本")
	if err := u.swapBinaries(newFiles, fromVer, rel.TagName); err != nil {
		return "", fmt.Errorf("install %s: %w", rel.TagName, err)
	}
	// Auto-upgrade sing-box to the latest release before the
	// gateway restarts, so the restarted bridges run the new
	// binary. Fail-soft: a failed upgrade never fails the
	// 5GPN-X update; the outcome is reported in the message.
	updatectx.Report(ctx, "正在检查 sing-box 版本")
	sb := u.upgradeSingBox(ctx)
	if sb.upgraded {
		log.Printf("update: sing-box auto-upgraded to %s", sb.version)
	} else {
		log.Printf("update: sing-box not upgraded: %s", sb.note)
	}
	notifyOnce := func(msg string) {
		if u.cfg.Notify != nil {
			u.cfg.Notify(msg)
		}
	}
	updatectx.Report(ctx, "正在重启网关并检查健康状态")
	updateErr := u.restartAndCheck(ctx)
	if updateErr == nil {
		// The gateway is up, but is it the new version? A
		// health check alone cannot catch a mislabelled tag or
		// a stale cached tarball.
		updatectx.Report(ctx, "正在核对已安装版本")
		updateErr = u.checkNewVersion(ctx, rel.TagName)
	}
	if updateErr != nil {
		// The new binaries did not come up healthy, or did not
		// report the target version: roll back to the backed-up
		// binaries and restart again. A swapped sing-box is
		// restored too, so a bad sing-box cannot strand the
		// rolled-back gateway on a binary it never ran.
		updatectx.Report(ctx, "更新检查失败，正在回退到原版本")
		rbErr := u.restoreBinaries(fromVer)
		if sb.upgraded && sb.backup != "" {
			if rErr := u.restoreOne(sb.backup, filepath.Join(u.cfg.BinDir, "sing-box")); rErr != nil {
				rbErr = errors.Join(rbErr, fmt.Errorf("restore sing-box: %w", rErr))
			}
		}
		var reErr error
		if rbErr == nil {
			reErr = u.restartAndCheck(ctx)
		}
		msg := fmt.Sprintf("自更新到 %s 失败（%v），已回退到 %s", rel.TagName, updateErr, fromVer)
		if rbErr != nil {
			msg = fmt.Sprintf("自更新到 %s 失败（%v），回退也失败（%v），请手动处理", rel.TagName, updateErr, rbErr)
		} else if reErr != nil {
			msg = fmt.Sprintf("自更新到 %s 失败（%v），已回退到 %s，但重启后健康检查仍失败（%v），请手动处理", rel.TagName, updateErr, fromVer, reErr)
		}
		notifyOnce(msg)
		return msg, fmt.Errorf("update to %s failed; %s", rel.TagName, strings.ToLower(msg))
	}
	// Gateway is healthy on the new binaries. Prune old backup
	// pairs (best-effort): keep the last 2 versions so the Bot
	// still offers a rollback target, but old pairs do not
	// accumulate forever.
	if err := u.pruneBackups(2); err != nil {
		log.Printf("update: prune old backups: %v", err)
	}
	// Write the update-complete marker BEFORE restarting the Bot:
	// the restarted Bot (new binary) reads it on startup and tells
	// the admins the new version, then deletes it. Without the
	// marker the Bot would die mid-update and the user would
	// never see the result.
	if err := u.writeUpdateNotify(ctx, rel.TagName); err != nil {
		log.Printf("update: write notify marker: %v", err)
	}
	// Keep the marker on restart failure: the next Bot start can still
	// confirm the installed version. The healthy gateway stays in place.
	updatectx.Report(ctx, "网关检查通过，正在重启 Bot")
	if err := u.systemctl().Restart(ctx, UnitTgBot); err != nil {
		msg := fmt.Sprintf("网关已更新到 %s，但 Bot 重启失败，请手动重启 %s", rel.TagName, UnitTgBot)
		return msg, fmt.Errorf("%s: %w", msg, err)
	}
	msg := fmt.Sprintf("已更新到 %s", rel.TagName)
	if recovered {
		msg += "（已恢复上次未完成的更新）"
	}
	msg += "，" + sb.note
	return msg, nil
}

// UpgradeSingBox upgrades only the sing-box binary to the latest
// upstream release, for when 5GPN-X itself is already current.
// sing-box ships on its own cadence: before this, the auto-upgrade
// ran only inside Apply, so a sing-box release with no matching
// 5GPN-X release could never be installed from the Bot — tapping
// 检查更新 just said 已是最新版本. The upgrade takes the same update
// lock as Apply, swaps the binary (backing the old one up first),
// restarts the gateway so the bridges run the new binary, and
// health-checks; a failed check restores the old sing-box and
// restarts again. The Bot binary does not change, so the Bot is
// not restarted and no update-notify marker is written. A check
// that finds sing-box already latest (or cannot reach GitHub)
// changes nothing and restarts nothing.
func (u *Updater) UpgradeSingBox(ctx context.Context) (string, error) {
	release, err := acquireUpdateLock(u.lockPath())
	if err != nil {
		return "", err
	}
	defer release()
	// A previous Apply killed mid-swap leaves a journal and a
	// half-swapped pair; restore it before touching binaries.
	if _, err := u.recoverSwapJournal(ctx); err != nil {
		return "", fmt.Errorf("recovering incomplete swap: %w", err)
	}
	sb := u.upgradeSingBox(ctx)
	if !sb.upgraded {
		// Already latest, or the upgrade failed soft: nothing
		// was swapped, so nothing restarts.
		log.Printf("update: sing-box not upgraded: %s", sb.note)
		return sb.note, nil
	}
	log.Printf("update: sing-box auto-upgraded to %s", sb.version)
	if err := u.restartAndCheck(ctx); err != nil {
		// The new sing-box did not come up healthy: restore the
		// backed-up binary and restart again, so a bad sing-box
		// cannot strand the gateway.
		var rbErr error
		if sb.backup != "" {
			rbErr = u.restoreOne(sb.backup, filepath.Join(u.cfg.BinDir, "sing-box"))
		}
		var reErr error
		if rbErr == nil {
			reErr = u.restartAndCheck(ctx)
		}
		msg := fmt.Sprintf("sing-box 升到 %s 后健康检查失败（%v），已回退旧版", sb.version, err)
		if rbErr != nil {
			msg = fmt.Sprintf("sing-box 升到 %s 后健康检查失败（%v），回退也失败（%v），请手动处理", sb.version, err, rbErr)
		} else if reErr != nil {
			msg = fmt.Sprintf("sing-box 升到 %s 后健康检查失败（%v），已回退旧版，但重启后健康检查仍失败（%v），请手动处理", sb.version, err, reErr)
		}
		if u.cfg.Notify != nil {
			u.cfg.Notify(msg)
		}
		return msg, fmt.Errorf("sing-box upgrade to %s failed; %s", sb.version, strings.ToLower(msg))
	}
	return sb.note, nil
}

// pruneBackups removes backup pairs for all but the newest keep
// versions (by backup mtime), so per-version backups do not
// accumulate forever. The just-installed version's rollback target
// (fromVer) is the newest pair and is always kept.
func (u *Updater) pruneBackups(keep int) error {
	vers := u.Versions()
	if len(vers) <= keep {
		return nil
	}
	var errs []error
	for _, ver := range vers[keep:] {
		for _, binary := range []string{"5gpn-go", "5gpn-ctl"} {
			if err := os.Remove(u.backupPath(binary, ver)); err != nil && !os.IsNotExist(err) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// updateNotifyPath is where the update-complete marker lives.
func (u *Updater) updateNotifyPath() string {
	if u.cfg.UpdateNotifyPath != "" {
		return u.cfg.UpdateNotifyPath
	}
	return "/var/lib/5gpn/update-notify.json"
}

// writeUpdateNotify records the new version so the restarted Bot
// can report it. Best-effort: a write failure only loses the
// notification, never the update itself. The write is atomic
// (temp file + rename) so a kill mid-write never leaves a torn
// marker for the Bot to parse.
func (u *Updater) writeUpdateNotify(ctx context.Context, tag string) error {
	path := u.updateNotifyPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	chatID, messageID := updatectx.Panel(ctx)
	data, err := json.Marshal(struct {
		Version   string `json:"version"`
		ChatID    int64  `json:"chat_id,omitempty"`
		MessageID int64  `json:"message_id,omitempty"`
	}{tag, chatID, messageID})
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o600)
}

// UpdateNotifyPath returns the update-complete marker path (the
// Bot reads and deletes it on startup).
func UpdateNotifyPath() string { return "/var/lib/5gpn/update-notify.json" }

// Rollback restores the backed-up binaries for tag, restarts, and
// health-checks. Notify fires at most once, only on failure.
// After the restart it verifies the restored gateway binary
// actually reports the rollback target, and clears the
// update-notify marker so the Bot does not report an update that
// was undone. The whole operation takes the update lock, like
// Apply, so it cannot race an install.
func (u *Updater) Rollback(ctx context.Context, tag string) (string, error) {
	release, err := acquireUpdateLock(u.lockPath())
	if err != nil {
		return "", err
	}
	defer release()
	ver := strings.TrimPrefix(tag, "v")
	if err := u.restoreBinaries(ver); err != nil {
		return "", err
	}
	if err := u.restartAndCheck(ctx); err != nil {
		msg := fmt.Sprintf("回退到 %s 后健康检查失败（%v），请手动处理", tag, err)
		if u.cfg.Notify != nil {
			u.cfg.Notify(msg)
		}
		return "", fmt.Errorf("rollback to %s failed health check: %w", tag, err)
	}
	// The restore + restart succeeded, but is the binary really
	// the target version? A mislabelled backup would leave the
	// newer binary in place while the Bot reports a rollback.
	got, err := u.versionOf(ctx, filepath.Join(u.cfg.BinDir, "5gpn-go"))
	if err != nil {
		return "", fmt.Errorf("rollback to %s: version check failed: %w", tag, err)
	}
	if got != ver {
		return "", fmt.Errorf("rollback to %s: restored binary reports version %q", tag, got)
	}
	// Clear the stale notice before restarting the Bot on the restored binary.
	_ = os.Remove(u.updateNotifyPath())
	if err := u.systemctl().Restart(ctx, UnitTgBot); err != nil {
		msg := fmt.Sprintf("网关已回退到 %s，但 Bot 重启失败，请手动重启 %s", tag, UnitTgBot)
		return msg, fmt.Errorf("%s: %w", msg, err)
	}
	return fmt.Sprintf("已回退到 %s", tag), nil
}

// Versions lists the backed-up versions, newest first (by backup
// mtime). A version is listed only when BOTH binaries have a
// backup for it: a lone 5gpn-go.<ver> without its 5gpn-ctl.<ver>
// pair cannot be rolled back to (restoreBinaries needs both),
// so advertising it would offer a rollback that fails.
func (u *Updater) Versions() []string {
	entries, err := os.ReadDir(u.cfg.BackupDir)
	if err != nil {
		return nil
	}
	type ver struct {
		name string
		mod  time.Time
	}
	seen := map[string]time.Time{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "5gpn-go.") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		ver := strings.TrimPrefix(name, "5gpn-go.")
		// Both halves of the pair must exist.
		if _, err := os.Stat(u.backupPath("5gpn-ctl", ver)); err != nil {
			continue
		}
		if prev, ok := seen[ver]; !ok || info.ModTime().After(prev) {
			seen[ver] = info.ModTime()
		}
	}
	vers := make([]ver, 0, len(seen))
	for name, mod := range seen {
		vers = append(vers, ver{name, mod})
	}
	sort.Slice(vers, func(i, j int) bool { return vers[i].mod.After(vers[j].mod) })
	out := make([]string, 0, len(vers))
	for _, v := range vers {
		out = append(out, v.name)
	}
	return out
}
