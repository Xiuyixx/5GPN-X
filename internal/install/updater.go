package install

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/service"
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
	// Default http.DefaultClient with a 60s timeout.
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
	// marker ({"version": "1.2.3"}) after a successful update,
	// so the restarted Bot can tell the admins the new version.
	// "" means /var/lib/5gpn/update-notify.json. The Bot reads
	// and deletes it on startup; without it the Bot would die
	// mid-update and the user would never see the result.
	UpdateNotifyPath string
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

// download fetches a URL into dir and returns the file path.
func (u *Updater) download(ctx context.Context, url, dir, name string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "5gpn-x-updater")
	resp, err := u.httpClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: %s", url, resp.Status)
	}
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		return "", err
	}
	return path, f.Close()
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
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("tarball entry %s is not a regular file", name)
		}
		path := filepath.Join(dir, name)
		dst, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return nil, err
		}
		if _, err := io.Copy(dst, tr); err != nil {
			dst.Close()
			return nil, err
		}
		if err := dst.Close(); err != nil {
			return nil, err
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

// swapBinaries installs new binaries over BinDir, keeping the old
// ones in BackupDir under the current version. On any failure it
// attempts to put the old binaries back.
func (u *Updater) swapBinaries(newFiles map[string]string, fromVer string) error {
	if err := os.MkdirAll(u.cfg.BackupDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(u.cfg.BinDir, 0o755); err != nil {
		return err
	}
	swapped := []string{}
	for _, binary := range []string{"5gpn-go", "5gpn-ctl"} {
		current := filepath.Join(u.cfg.BinDir, binary)
		backup := u.backupPath(binary, fromVer)
		if _, err := os.Stat(current); err == nil {
			if err := copyFile(current, backup, 0o755); err != nil {
				return err
			}
		}
		if err := renameFile(newFiles[binary], current); err != nil {
			// Best-effort restore of what already moved. A
			// failed restore must not be silent: BinDir would
			// be left half-swapped with no record of it.
			var restoreErr error
			for _, done := range swapped {
				if rerr := copyFile(u.backupPath(done, fromVer), filepath.Join(u.cfg.BinDir, done), 0o755); rerr != nil && restoreErr == nil {
					restoreErr = rerr
				}
			}
			if restoreErr != nil {
				return fmt.Errorf("swap %s: %w; restore of already-swapped binaries also failed: %v", binary, err, restoreErr)
			}
			return err
		}
		swapped = append(swapped, binary)
	}
	return nil
}

// restoreBinaries puts the backed-up binaries for ver back into
// BinDir (used on health-check failure).
func (u *Updater) restoreBinaries(ver string) error {
	for _, binary := range []string{"5gpn-go", "5gpn-ctl"} {
		backup := u.backupPath(binary, ver)
		if _, err := os.Stat(backup); err != nil {
			return fmt.Errorf("no backup for %s %s: %w", binary, ver, err)
		}
		if err := copyFile(backup, filepath.Join(u.cfg.BinDir, binary), 0o755); err != nil {
			return err
		}
	}
	return nil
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

// checkNewVersion verifies the swapped-in gateway binary actually
// reports the target release version. A health check alone cannot
// catch a mislabelled tag or a stale cached tarball: the gateway
// would come up healthy on the old version while the Bot reports
// "已更新到 vX.Y.Z".
func (u *Updater) checkNewVersion(ctx context.Context, tag string) error {
	want := strings.TrimPrefix(tag, "v")
	got, err := u.versionOf(ctx, filepath.Join(u.cfg.BinDir, "5gpn-go"))
	if err != nil {
		return fmt.Errorf("new binary version check failed: %w", err)
	}
	if got != want {
		return fmt.Errorf("new binary reports version %q, want %q", got, want)
	}
	return nil
}

// Apply installs the given release tag ("" = latest) with
// automatic rollback on health-check failure. The returned string
// is the human-readable outcome; on rollback it names both
// versions. Notify fires at most once, only on the rollback path.
func (u *Updater) Apply(ctx context.Context, tag string) (string, error) {
	rel, err := u.fetchRelease(ctx, tag)
	if err != nil {
		return "", err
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
	tarballPath, err := u.download(ctx, assetURL, work, tarballName)
	if err != nil {
		return "", err
	}
	checksumsPath, err := u.download(ctx, checksumsURL, work, checksumsName)
	if err != nil {
		return "", err
	}
	if err := verifyChecksum(tarballPath, checksumsPath, tarballName); err != nil {
		return "", err
	}
	newFiles, err := extractBinaries(tarballPath, work)
	if err != nil {
		return "", err
	}
	fromVer := u.cfg.CurrentVersion
	if err := u.swapBinaries(newFiles, fromVer); err != nil {
		return "", fmt.Errorf("install %s: %w", rel.TagName, err)
	}
	notifyOnce := func(msg string) {
		if u.cfg.Notify != nil {
			u.cfg.Notify(msg)
		}
	}
	updateErr := u.restartAndCheck(ctx)
	if updateErr == nil {
		// The gateway is up, but is it the new version? A
		// health check alone cannot catch a mislabelled tag or
		// a stale cached tarball.
		updateErr = u.checkNewVersion(ctx, rel.TagName)
	}
	if updateErr != nil {
		// The new binaries did not come up healthy, or did not
		// report the target version: roll back to the backed-up
		// binaries and restart again.
		rbErr := u.restoreBinaries(fromVer)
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
	// Gateway is healthy on the new binaries. Write the
	// update-complete marker BEFORE restarting the Bot: the
	// restarted Bot (new binary) reads it on startup and tells
	// the admins the new version, then deletes it. Without the
	// marker the Bot would die mid-update and the user would
	// never see the result.
	if err := u.writeUpdateNotify(rel.TagName); err != nil {
		log.Printf("update: write notify marker: %v", err)
	}
	// Restart the Bot so it runs the new binary — this is what
	// makes the NEXT update work from the Bot too. Best-effort:
	// a failed restart leaves the old Bot running (it still
	// serves the old binary), and the marker tells the next
	// Bot start to report the update.
	u.restartBot(ctx)
	return fmt.Sprintf("已更新到 %s", rel.TagName), nil
}

// restartBot restarts the Telegram Bot service so it runs the
// binaries now on disk. Best-effort and log-only on failure.
func (u *Updater) restartBot(ctx context.Context) {
	if err := u.systemctl().Restart(ctx, UnitTgBot); err != nil {
		log.Printf("update: restart %s: %v", UnitTgBot, err)
	}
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
// notification, never the update itself.
func (u *Updater) writeUpdateNotify(tag string) error {
	path := u.updateNotifyPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.Marshal(map[string]string{"version": tag})
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// UpdateNotifyPath returns the update-complete marker path (the
// Bot reads and deletes it on startup).
func UpdateNotifyPath() string { return "/var/lib/5gpn/update-notify.json" }

// Rollback restores the backed-up binaries for tag, restarts, and
// health-checks. Notify fires at most once, only on failure.
func (u *Updater) Rollback(ctx context.Context, tag string) (string, error) {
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
	// The Bot was running the newer binary in memory; restart it
	// to the restored binaries on disk (same reason as Apply).
	u.restartBot(ctx)
	return fmt.Sprintf("已回退到 %s", tag), nil
}

// Versions lists the backed-up versions, newest first (by backup
// mtime).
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
