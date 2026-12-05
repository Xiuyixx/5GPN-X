package process

import (
	"archive/tar"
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

// SHA256 pins the official sing-box 1.14.7 tarballs
// (DATAPLANE_SPIKE.md §5, verified by two independent downloads).
// Upstream ships NO checksum file for this release (no
// sha256sums.txt / .sha256 / .sig among the 100+ release assets;
// .../download/v1.14.7/sha256sums.txt is a 404), so the digests are
// pinned here in code, exactly like the mihomo/mosdns locking the
// shell installers already did — never downloaded and trusted.
var SHA256 = map[string]string{
	"amd64": "f75e976ec0159c7d4734708d66247303a3f5c923614aa37c5764bfd82e57b97a",
	"arm64": "281d1ac13395622b14c79db146403fdae6d16b1eb7ac421dfbc29e55a6e0d54a",
}

// TarballSize is the expected byte size of each official tarball
// (spike §5); Install rejects a download of a different size before
// even hashing, so a truncated download fails fast with a clear
// message instead of a bare checksum mismatch.
var TarballSize = map[string]int64{
	"amd64": 32006206,
	"arm64": 29416390,
}

// ReleaseBase is the GitHub release download base for v1.14.7.
const ReleaseBase = "https://github.com/SagerNet/sing-box/releases/download/v1.14.7"

// Spec is one locked sing-box tarball: version, arch, URL, pinned
// SHA256 and expected size.
type Spec struct {
	Version string
	Arch    string
	URL     string
	SHA256  string
	Size    int64
}

// FileName is the release asset name, e.g.
// sing-box-1.14.7-linux-amd64.tar.gz.
func (s Spec) FileName() string { return filepath.Base(s.URL) }

// SpecFor returns the locked spec for arch ("" means the runtime's
// GOARCH). Any arch without a pinned digest fails closed: an
// unpinned sing-box must never be installed silently.
func SpecFor(arch string) (Spec, error) {
	if arch == "" {
		arch = runtime.GOARCH
	}
	sha, ok := SHA256[arch]
	if !ok {
		return Spec{}, fmt.Errorf("no pinned sing-box %s checksum for arch %q", Version, arch)
	}
	size, ok := TarballSize[arch]
	if !ok {
		return Spec{}, fmt.Errorf("no pinned sing-box %s size for arch %q", Version, arch)
	}
	return Spec{
		Version: Version,
		Arch:    arch,
		URL:     fmt.Sprintf("%s/sing-box-%s-linux-%s.tar.gz", ReleaseBase, Version, arch),
		SHA256:  sha,
		Size:    size,
	}, nil
}

var versionRe = regexp.MustCompile(`sing-box version ([0-9]+\.[0-9]+\.[0-9]+)`)

// VerifyVersion runs `<binary> version` and requires the output to
// name exactly the locked version. It returns the version found.
// The full output is included in the error (truncated) so a wrong
// binary is diagnosable from the error alone.
func VerifyVersion(ctx context.Context, binary string) (string, error) {
	if binary == "" {
		return "", fmt.Errorf("sing-box binary path is required")
	}
	cmd := exec.CommandContext(ctx, binary, "version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("sing-box version failed for %s: %w: %s", binary, err, truncateOutput(strings.TrimSpace(string(out)), 2048))
	}
	m := versionRe.FindStringSubmatch(string(out))
	if m == nil {
		return "", fmt.Errorf("sing-box version output did not contain a version: %s", truncateOutput(strings.TrimSpace(string(out)), 2048))
	}
	if m[1] != Version {
		return "", fmt.Errorf("sing-box version mismatch: want %s, got %s (output: %s)", Version, m[1], truncateOutput(strings.TrimSpace(string(out)), 2048))
	}
	return m[1], nil
}

// CheckConfig runs `sing-box check -c <configPath>` with ctx as the
// deadline. A nil ctx uses context.Background. On failure the error
// carries sing-box's own output verbatim — that output names the
// bad field, which is the diagnosis.
func CheckConfig(ctx context.Context, binary, configPath string) error {
	if binary == "" {
		return fmt.Errorf("sing-box binary path is required")
	}
	if configPath == "" {
		return fmt.Errorf("sing-box config path is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, binary, "check", "-c", configPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sing-box check failed for %s: %w: %s", configPath, err, truncateOutput(strings.TrimSpace(string(out)), 4096))
	}
	return nil
}

// Install downloads the locked tarball for arch, verifies size and
// SHA256, extracts it to a staging directory, verifies the staged
// binary's version, then atomically installs it at dest (0755). A
// failed download, size/checksum mismatch or version mismatch never
// touches an already-installed binary.
//
// The tarball also contains libcronet.so and LICENSE. libcronet.so
// is deliberately NOT installed (U6): the sing-box binary is built
// with CGO disabled (spike §5), so the companion is not
// load-bearing — the release tarball ships it, but no process
// loads it, and installing it only kept a dead .so on the host
// (a leftover the 2026-11-28 audit flagged in /opt/5gpn/bin).
// The staging copy is discarded with the staging directory.
func Install(ctx context.Context, arch, dest string, download Downloader) error {
	if dest == "" {
		return fmt.Errorf("sing-box install destination is required")
	}
	spec, err := SpecFor(arch)
	if err != nil {
		return err
	}
	if download == nil {
		download = service.DefaultDownloader
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tmp, err := os.CreateTemp("", "sing-box-*.tar.gz")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpName)
	if err := download(ctx, spec.URL, tmpName); err != nil {
		return fmt.Errorf("download %s: %w", spec.URL, err)
	}
	if info, err := os.Stat(tmpName); err != nil {
		return err
	} else if info.Size() != spec.Size {
		return fmt.Errorf("sing-box %s/%s download size mismatch: want %d bytes, got %d", spec.Version, spec.Arch, spec.Size, info.Size())
	}
	if err := service.VerifySHA256(tmpName, spec.SHA256); err != nil {
		return fmt.Errorf("sing-box %s/%s %w", spec.Version, spec.Arch, err)
	}
	parent := filepath.Dir(dest)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(parent, ".sing-box-extract-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if err := extractTarball(tmpName, staging); err != nil {
		return err
	}
	staged, err := findInTree(staging, "sing-box")
	if err != nil {
		return err
	}
	if err := os.Chmod(staged, 0o755); err != nil {
		return err
	}
	// Verify the staged binary before it replaces anything live.
	if _, err := VerifyVersion(ctx, staged); err != nil {
		return fmt.Errorf("downloaded sing-box failed version verification: %w", err)
	}
	if err := os.Chmod(staged, 0o755); err != nil {
		return err
	}
	if err := os.Rename(staged, dest); err != nil {
		return fmt.Errorf("install %s: %w", dest, err)
	}
	return nil
}

// extractTarball extracts a .tar.gz into dest, rejecting absolute
// paths, ".." escapes and non-regular entries (same policy as
// service.InstallTarGzip).
func extractTarball(archive, dest string) error {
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
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		clean := filepath.Clean("/" + hdr.Name)
		if clean == "/" {
			continue
		}
		target := filepath.Join(dest, clean)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode).Perm())
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, tr); err != nil {
				out.Close()
				return err
			}
			out.Close()
		default:
			return fmt.Errorf("extract: unsupported tar entry %q (type %c)", hdr.Name, hdr.Typeflag)
		}
	}
}

// findInTree finds a regular file named name anywhere under root
// (the tarball lays it out top-level today; a one-level vendor
// directory must not break the install).
func findInTree(root, name string) (string, error) {
	var found string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if found != "" {
			return filepath.SkipAll
		}
		if !d.IsDir() && d.Name() == name {
			info, err := d.Info()
			if err != nil {
				return err
			}
			if info.Mode().IsRegular() {
				found = path
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if found == "" {
		return "", fmt.Errorf("tarball contains no %q file", name)
	}
	return found, nil
}

// sha256Hex is a small helper shared by the tests in this package.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
