package service

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Downloader fetches url into dest (a file path the caller created).
// The default is DefaultDownloader; tests inject a fake that writes canned
// bytes so no network is ever touched.
type Downloader func(ctx context.Context, url, dest string) error

// DefaultDownloader is an HTTP GET that requires a 200 response and writes
// the body to dest. It mirrors curl -fsSL (fail on HTTP error) used by the
// shell installers.
func DefaultDownloader(ctx context.Context, url, dest string) error {
	return downloadWithTimeout(ctx, url, dest, 120*time.Second)
}

// DownloaderWithTimeout returns a Downloader like DefaultDownloader but
// with the given total timeout for one download. The default 120s is far
// too short for a large file on a slow link — the Go toolchain is ~70MB,
// which needs ~35 minutes at ~35KB/s — so the installer uses a generous
// timeout instead of failing a download that is merely slow.
func DownloaderWithTimeout(timeout time.Duration) Downloader {
	return func(ctx context.Context, url, dest string) error {
		return downloadWithTimeout(ctx, url, dest, timeout)
	}
}

func downloadWithTimeout(ctx context.Context, url, dest string, timeout time.Duration) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: unexpected HTTP status %s", url, resp.Status)
	}
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, resp.Body); err != nil {
		return fmt.Errorf("download %s: %w", url, err)
	}
	return nil
}

// BinarySpec is one locked binary: a fixed version, a fixed download URL and
// the pinned SHA256 of the archive/file. An empty SHA256 is refused by
// InstallBinary unless AllowUnpinned is set: the shell originals warned and
// continued for an overridden mosdns version, but an unverified DNS-facing
// binary must not be installed silently, so the Go installer fails closed.
type BinarySpec struct {
	// Name is a short identifier, e.g. "go" or "quic-proxy".
	Name string
	// Version is the locked version, e.g. "1.23.12".
	Version string
	// URL is the exact download URL.
	URL string
	// SHA256 is the pinned hex digest of the downloaded file.
	SHA256 string
	// DestPath is the install target: the binary path for InstallBinary,
	// the extraction directory for InstallTarGzip.
	DestPath string
	// AllowUnpinned permits installing without a SHA256. Only for local
	// development overrides; never set for production installs.
	AllowUnpinned bool
}

func (s BinarySpec) validate() error {
	if s.Name == "" {
		return fmt.Errorf("binary name is required")
	}
	if s.Version == "" {
		return fmt.Errorf("binary %s: version is required", s.Name)
	}
	if s.URL == "" {
		return fmt.Errorf("binary %s: download URL is required", s.Name)
	}
	if s.DestPath == "" {
		return fmt.Errorf("binary %s: destination path is required", s.Name)
	}
	if s.SHA256 == "" && !s.AllowUnpinned {
		return fmt.Errorf("binary %s: no pinned SHA256 for version %s; refusing unpinned install", s.Name, s.Version)
	}
	return nil
}

// ArchForMachine maps uname -m output to a Go release arch, exactly as the
// shell installers did (x86_64/amd64 -> amd64, aarch64/arm64 -> arm64).
func ArchForMachine(machine string) (string, error) {
	switch machine {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("unsupported architecture: %s", machine)
	}
}

// GoToolchainSHA256 is the pinned SHA256 of the official Go release tarball
// for GO_VER 1.23.12, copied from install_deps in services.sh
// (https://go.dev/dl/?mode=json&include=all). 1.23.12 is the latest
// 1.23.x patch release; the digests below are the linux-amd64 and
// linux-arm64 archive hashes from that listing.
var GoToolchainSHA256 = map[string]string{
	"amd64": "d3847fef834e9db11bf64e3fb34db9c04db14e068eeb064f49af747010454f90",
	"arm64": "52ce172f96e21da53b1ae9079808560d49b02ac86cecfa457217597f9bc28ab3",
}

// GoToolchainSpec returns the locked Go toolchain archive spec for the given
// version and release arch. Only the locked version 1.23.12 has a pinned
// digest; any other version fails closed (see BinarySpec).
func GoToolchainSpec(version, arch string) (BinarySpec, error) {
	sha, ok := GoToolchainSHA256[arch]
	if version != GoToolchainVersion || !ok {
		return BinarySpec{}, fmt.Errorf("no pinned checksum for go %s/%s", version, arch)
	}
	return BinarySpec{
		Name:     "go",
		Version:  version,
		URL:      fmt.Sprintf("https://go.dev/dl/go%s.linux-%s.tar.gz", version, arch),
		SHA256:   sha,
		DestPath: "/usr/local/go",
	}, nil
}

// VerifySHA256 checks that the file at path hashes to want (lowercase hex).
// It mirrors the shell check: sha256sum <file> compared against the pinned
// digest, refusing installation on mismatch.
func VerifySHA256(path, want string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return err
	}
	got := hex.EncodeToString(sum.Sum(nil))
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("checksum mismatch; aborting install (expected %s, got %s)", want, got)
	}
	return nil
}

// InstallBinary downloads spec, verifies its SHA256, then atomically
// installs it at DestPath (0755). The download goes to a temporary file in
// the destination directory and is renamed into place only after the
// checksum passes, so a failed download or a checksum mismatch never leaves
// a partial binary behind and never clobbers a previously installed one.
func InstallBinary(ctx context.Context, spec BinarySpec, download Downloader) error {
	if err := spec.validate(); err != nil {
		return err
	}
	if download == nil {
		download = DefaultDownloader
	}
	dir := filepath.Dir(spec.DestPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".install-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpName)
	if err := download(ctx, spec.URL, tmpName); err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	if spec.SHA256 != "" {
		if err := VerifySHA256(tmpName, spec.SHA256); err != nil {
			return fmt.Errorf("%s v%s (%s) %w", spec.Name, spec.Version, filepath.Base(spec.URL), err)
		}
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmpName, spec.DestPath); err != nil {
		return fmt.Errorf("install %s: %w", spec.DestPath, err)
	}
	return nil
}

// InstallTarGzip downloads a .tar.gz archive (spec), verifies its SHA256,
// then extracts it into DestPath, replacing any previous directory there.
// It mirrors install_deps' Go toolchain step: verify, rm -rf /usr/local/go,
// tar -C /usr/local -xzf. Entries with absolute paths or ".." components
// are rejected instead of extracted.
//
// A tarball whose entries all sit under one top-level directory (the
// official Go release tarball is `go/bin/go`, `go/pkg/...`, ...) is
// hoisted: the inner directory becomes DestPath, so the result is
// /usr/local/go/bin/go — not /usr/local/go/go/bin/go, which is what a
// naive rename of the staging directory produced (N5: the installer
// silently destroyed the toolchain and then failed at `go build`).
// A tarball with several top-level entries keeps its flat layout.
//
// The previous DestPath is only removed once the new tree is fully
// extracted and ready: it is first renamed aside, and restored if the
// final rename fails, so a failed install never destroys a working
// toolchain.
func InstallTarGzip(ctx context.Context, spec BinarySpec, download Downloader) error {
	if err := spec.validate(); err != nil {
		return err
	}
	if download == nil {
		download = DefaultDownloader
	}
	tmp, err := os.CreateTemp("", "5gpn-archive-*.tar.gz")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpName)
	if err := download(ctx, spec.URL, tmpName); err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	if spec.SHA256 != "" {
		if err := VerifySHA256(tmpName, spec.SHA256); err != nil {
			return fmt.Errorf("%s v%s %w", spec.Name, spec.Version, err)
		}
	}
	f, err := os.Open(tmpName)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("extract %s: %w", spec.URL, err)
	}
	defer gz.Close()
	parent := filepath.Dir(spec.DestPath)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(parent, ".extract-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if err := extractTar(gz, staging); err != nil {
		return err
	}
	src := staging
	if entries, err := os.ReadDir(staging); err == nil && len(entries) == 1 && entries[0].IsDir() {
		src = filepath.Join(staging, entries[0].Name())
	}
	// Move the old tree aside first; only remove it once the new
	// tree is in place, and restore it if the swap fails.
	var backup string
	if _, err := os.Lstat(spec.DestPath); err == nil {
		tmpFile, err := os.CreateTemp(parent, ".backup-*")
		if err != nil {
			return err
		}
		backup = tmpFile.Name()
		tmpFile.Close()
		_ = os.Remove(backup)
		if err := os.Rename(spec.DestPath, backup); err != nil {
			return fmt.Errorf("install %s: %w", spec.DestPath, err)
		}
	}
	if err := os.Rename(src, spec.DestPath); err != nil {
		if backup != "" {
			_ = os.Rename(backup, spec.DestPath)
		}
		return fmt.Errorf("install %s: %w", spec.DestPath, err)
	}
	if backup != "" {
		_ = os.RemoveAll(backup)
	}
	return nil
}

func extractTar(r io.Reader, dest string) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		// Reject absolute paths and parent-directory escapes.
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
			// Symlinks, devices and other special entries are never
			// installed from a downloaded archive.
			return fmt.Errorf("extract: unsupported tar entry %q (type %c)", hdr.Name, hdr.Typeflag)
		}
	}
}
