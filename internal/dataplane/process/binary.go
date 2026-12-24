package process

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/service"
)

// Downloader fetches url into dest. It is an alias for
// service.Downloader so callers can pass service.DefaultDownloader
// directly; tests inject a fake that writes canned bytes.
type Downloader = service.Downloader

const (
	MihomoVersion    = "1.19.35"
	releaseRoot      = "https://github.com/MetaCubeX/mihomo/releases/download/v"
	ReleaseBase      = releaseRoot + MihomoVersion
	MihomoAMD64Asset = "mihomo-linux-amd64-compatible-v" + MihomoVersion + ".gz"
	MihomoARM64Asset = "mihomo-linux-arm64-v" + MihomoVersion + ".gz"
)

// SHA256 and GzipSize pin the official Linux gzip archives, not the executables.
var SHA256 = map[string]string{
	"amd64": "798912cbd19709af3851cfa774870c60750f6475d78dbf3379b56c68cd81ed6f",
	"arm64": "c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94",
}
var GzipSize = map[string]int64{"amd64": 22782316, "arm64": 20698645}

// TarballSize retains the legacy API name.
var TarballSize = GzipSize

type Spec struct {
	Version, Arch, URL, SHA256 string
	Size                       int64
}

func (s Spec) FileName() string { return filepath.Base(s.URL) }

// SpecFor returns the locked release for arch (default: runtime.GOARCH).
func SpecFor(arch string) (Spec, error) {
	if arch == "" {
		arch = runtime.GOARCH
	}
	var asset string
	switch arch {
	case "amd64":
		asset = MihomoAMD64Asset
	case "arm64":
		asset = MihomoARM64Asset
	default:
		return Spec{}, fmt.Errorf("unsupported mihomo architecture %q", arch)
	}
	return Spec{Version: MihomoVersion, Arch: arch, URL: ReleaseBase + "/" + asset, SHA256: SHA256[arch], Size: GzipSize[arch]}, nil
}

var versionRe = regexp.MustCompile(`(?m)^Mihomo Meta v([0-9]+\.[0-9]+\.[0-9]+)(?:\s|$)`)

func InstalledVersion(ctx context.Context, binary string) (string, error) {
	if binary == "" {
		return "", fmt.Errorf("mihomo binary path is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, binary, "-v")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("mihomo version failed for %s: %w: %s", binary, err, truncateOutput(strings.TrimSpace(string(out)), 2048))
	}
	m := versionRe.FindStringSubmatch(string(out))
	if m == nil {
		return "", fmt.Errorf("mihomo version output did not contain a version: %s", truncateOutput(strings.TrimSpace(string(out)), 2048))
	}
	return m[1], nil
}

// VerifyVersionFor runs `<binary> -v` and requires the output
// to name exactly want. It returns the version found. The full
// output is included in the error (truncated) so a wrong binary is
// diagnosable from the error alone.
func VerifyVersionFor(ctx context.Context, binary, want string) (string, error) {
	v, err := InstalledVersion(ctx, binary)
	if err != nil {
		return "", err
	}
	if v != want {
		return "", fmt.Errorf("mihomo version mismatch: want %s, got %s", want, v)
	}
	return v, nil
}

// VerifyVersion runs `<binary> -v` and requires the output to
// name exactly the locked version. It returns the version found.
func VerifyVersion(ctx context.Context, binary string) (string, error) {
	return VerifyVersionFor(ctx, binary, MihomoVersion)
}

// CheckConfig runs `mihomo -t -f <configPath>` with ctx as the
// deadline. A nil ctx uses context.Background. On failure the error
// carries mihomo's own output verbatim — that output names the
// bad field, which is the diagnosis.
func CheckConfig(ctx context.Context, binary, configPath string) error {
	if binary == "" {
		return fmt.Errorf("mihomo binary path is required")
	}
	if configPath == "" {
		return fmt.Errorf("mihomo config path is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, binary, "-t", "-f", configPath)
	// ProtectHome hides /root in service units; never initialize state there.
	cmd.Env = append(os.Environ(), "HOME="+filepath.Dir(configPath), "XDG_CONFIG_HOME="+filepath.Dir(configPath))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("mihomo check failed for %s: %w: %s", configPath, err, truncateOutput(strings.TrimSpace(string(out)), 4096))
	}
	return nil
}

// Install verifies the locked archive before executing or replacing anything.
func Install(ctx context.Context, arch, dest string, download Downloader) error {
	spec, err := SpecFor(arch)
	if err != nil {
		return err
	}
	return installVerified(ctx, spec, dest, download)
}

var mihomoVersionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// InstallVersion accepts only the pinned version without a caller-supplied digest.
func InstallVersion(ctx context.Context, version, arch, dest string, download Downloader, url string) error {
	if version != MihomoVersion {
		return fmt.Errorf("mihomo %s requires an official SHA256 digest", version)
	}
	spec, err := SpecFor(arch)
	if err != nil {
		return err
	}
	if spec.URL != url {
		return fmt.Errorf("expected official mihomo asset %s", spec.URL)
	}
	return installVerified(ctx, spec, dest, download)
}

// InstallVersionVerified requires the digest from the matching official GitHub
// release asset. The caller cannot override the built-in release pins.
func InstallVersionVerified(ctx context.Context, version, arch, dest string, download Downloader, url, digest string) error {
	if !mihomoVersionRe.MatchString(version) {
		return fmt.Errorf("invalid mihomo version %q (want X.Y.Z)", version)
	}
	spec, err := SpecFor(arch)
	if err != nil {
		return err
	}
	digest = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(digest)), "sha256:")
	if version != MihomoVersion {
		spec.URL = strings.ReplaceAll(spec.URL, "v"+MihomoVersion, "v"+version)
		spec.Version, spec.SHA256, spec.Size = version, digest, 0
	}
	if spec.URL != url {
		return fmt.Errorf("expected official mihomo asset %s", spec.URL)
	}
	if digest != spec.SHA256 {
		return fmt.Errorf("mihomo digest conflicts with pinned SHA256")
	}
	return installVerified(ctx, spec, dest, download)
}

func installVerified(ctx context.Context, spec Spec, dest string, download Downloader) error {
	if dest == "" {
		return fmt.Errorf("mihomo install destination is required")
	}
	if b, err := hex.DecodeString(spec.SHA256); err != nil || len(b) != sha256.Size {
		return fmt.Errorf("mihomo official SHA256 digest is required")
	}
	if download == nil {
		download = service.DefaultDownloader
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tmp, err := os.MkdirTemp("", "mihomo-download-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	archive := filepath.Join(tmp, spec.FileName())
	if err = download(ctx, spec.URL, archive); err != nil {
		return fmt.Errorf("download %s: %w", spec.URL, err)
	}
	if spec.Size > 0 {
		if st, e := os.Stat(archive); e != nil {
			return e
		} else if st.Size() != spec.Size {
			return fmt.Errorf("mihomo download size mismatch: want %d bytes, got %d", spec.Size, st.Size())
		}
	}
	if err = service.VerifySHA256(archive, spec.SHA256); err != nil {
		return fmt.Errorf("mihomo %s/%s %w", spec.Version, spec.Arch, err)
	}
	return installFromGzip(ctx, archive, dest, spec.Version)
}

func installFromGzip(ctx context.Context, archive, dest, want string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("extract %s: %w", archive, err)
	}
	defer gz.Close()
	parent := filepath.Dir(dest)
	if err = os.MkdirAll(parent, 0755); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(parent, ".mihomo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	staged := filepath.Join(dir, "mihomo")
	out, err := os.Create(staged)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, gz)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Chmod(staged, 0755); err != nil {
		return err
	}
	if _, err = VerifyVersionFor(ctx, staged, want); err != nil {
		return fmt.Errorf("downloaded mihomo failed version verification: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return os.Rename(staged, dest)
}
