package service

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func fakeDownloader(content []byte, err error) Downloader {
	return func(ctx context.Context, url, dest string) error {
		if err != nil {
			return err
		}
		return os.WriteFile(dest, content, 0o600)
	}
}

// A downloader with a short timeout must fail a download that is
// merely slow, and one with a generous timeout must let it finish:
// the installer's Go toolchain (~70MB) needs ~35 minutes at
// ~35KB/s, so the default 120s would kill a download that is
// working fine. This pins that the timeout parameter is actually
// honoured (a slow server that stalls mid-body).
func TestDownloaderWithTimeoutHonorsTimeout(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		// Trickle the body: one byte every 50ms, 5 bytes total
		// (~250ms). A 10ms timeout must fail; a 10s timeout must
		// let it finish.
		for i := 0; i < 5; i++ {
			_, _ = w.Write([]byte("x"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			time.Sleep(50 * time.Millisecond)
		}
	}))
	defer slow.Close()
	ctx := context.Background()
	dir := t.TempDir()
	if err := DownloaderWithTimeout(10*time.Millisecond)(ctx, slow.URL, filepath.Join(dir, "fast")); err == nil {
		t.Fatal("short-timeout download should fail on a trickling server")
	}
	if err := DownloaderWithTimeout(10*time.Second)(ctx, slow.URL, filepath.Join(dir, "slow")); err != nil {
		t.Fatalf("generous-timeout download should succeed on a trickling server: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "slow")); err != nil || string(got) != "xxxxx" {
		t.Fatalf("downloaded body = %q, err = %v, want xxxxx", got, err)
	}
}

func TestVerifySHA256(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	content := []byte("5gpn-x")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifySHA256(path, sha256Hex(content)); err != nil {
		t.Fatalf("valid checksum rejected: %v", err)
	}
	err := VerifySHA256(path, sha256Hex([]byte("other")))
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("mismatch should fail with checksum mismatch, got %v", err)
	}
	if !strings.Contains(err.Error(), sha256Hex([]byte("other"))) {
		t.Fatalf("mismatch error should name the expected digest, got %v", err)
	}
}

func TestInstallBinarySuccess(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "bin", "quic-proxy")
	content := []byte("fake binary")
	spec := BinarySpec{Name: "quic-proxy", Version: "test", URL: "https://example.invalid/quic-proxy", SHA256: sha256Hex(content), DestPath: dest}
	if err := InstallBinary(context.Background(), spec, fakeDownloader(content, nil)); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("installed content mismatch")
	}
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("installed mode = %o, want 0755", info.Mode().Perm())
	}
	entries, err := os.ReadDir(filepath.Join(dir, "bin"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func TestInstallBinaryChecksumMismatchKeepsOldBinary(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "bin", "quic-proxy")
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		t.Fatal(err)
	}
	old := []byte("previous good binary")
	if err := os.WriteFile(dest, old, 0o755); err != nil {
		t.Fatal(err)
	}
	bad := []byte("tampered")
	spec := BinarySpec{Name: "quic-proxy", Version: "test", URL: "https://example.invalid/quic-proxy", SHA256: sha256Hex([]byte("genuine")), DestPath: dest}
	err := InstallBinary(context.Background(), spec, fakeDownloader(bad, nil))
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch, got %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, old) {
		t.Fatalf("checksum failure clobbered the installed binary")
	}
}

func TestInstallBinaryDownloadFailureCreatesNothing(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "bin", "quic-proxy")
	spec := BinarySpec{Name: "quic-proxy", Version: "test", URL: "https://example.invalid/quic-proxy", SHA256: sha256Hex([]byte("x")), DestPath: dest, AllowUnpinned: false}
	err := InstallBinary(context.Background(), spec, fakeDownloader(nil, errors.New("network down")))
	if err == nil || !strings.Contains(err.Error(), "download failed") {
		t.Fatalf("expected download failed, got %v", err)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("failed download left a destination file: %v", err)
	}
}

func TestInstallBinaryRefusesUnpinned(t *testing.T) {
	spec := BinarySpec{Name: "go", Version: "9.9.9", URL: "https://example.invalid/go.tar.gz", DestPath: "/tmp/x"}
	if err := InstallBinary(context.Background(), spec, fakeDownloader([]byte("x"), nil)); err == nil {
		t.Fatalf("unpinned install should be refused")
	}
}

func TestGoToolchainSpecAndArch(t *testing.T) {
	spec, err := GoToolchainSpec("1.23.12", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if spec.URL != "https://go.dev/dl/go1.23.12.linux-amd64.tar.gz" {
		t.Fatalf("go URL = %q", spec.URL)
	}
	if spec.SHA256 != "d3847fef834e9db11bf64e3fb34db9c04db14e068eeb064f49af747010454f90" {
		t.Fatalf("go amd64 SHA = %q", spec.SHA256)
	}
	spec, err = GoToolchainSpec("1.23.12", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if spec.SHA256 != "52ce172f96e21da53b1ae9079808560d49b02ac86cecfa457217597f9bc28ab3" {
		t.Fatalf("go arm64 SHA = %q", spec.SHA256)
	}
	if _, err := GoToolchainSpec("1.23.0", "amd64"); err == nil {
		t.Fatalf("unlocked go version should fail closed")
	}
	// The old 1.22.4 lock must fail closed too: it cannot build a
	// go 1.23 module without a toolchain download (D29).
	if _, err := GoToolchainSpec("1.22.4", "amd64"); err == nil {
		t.Fatalf("old go 1.22.4 lock should fail closed")
	}
	for machine, want := range map[string]string{"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"} {
		got, err := ArchForMachine(machine)
		if err != nil || got != want {
			t.Fatalf("ArchForMachine(%q) = %q, %v, want %q", machine, got, err, want)
		}
	}
	if _, err := ArchForMachine("riscv64"); err == nil {
		t.Fatalf("unsupported arch should fail")
	}
}

func makeTarGzip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestInstallTarGzip(t *testing.T) {
	dir := t.TempDir()
	archive := makeTarGzip(t, map[string]string{"go/bin/go": "go-binary"})
	spec := BinarySpec{Name: "go", Version: "1.22.4", URL: "https://example.invalid/go.tar.gz", SHA256: sha256Hex(archive), DestPath: filepath.Join(dir, "go")}
	if err := InstallTarGzip(context.Background(), spec, fakeDownloader(archive, nil)); err != nil {
		t.Fatal(err)
	}
	// N5: a tarball with a single top-level directory is hoisted,
	// so the Go release lands at <dest>/bin/go — not
	// <dest>/go/bin/go, which is what the old staging rename
	// produced (and which silently destroyed the toolchain).
	got, err := os.ReadFile(filepath.Join(dir, "go", "bin", "go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "go-binary" {
		t.Fatalf("extracted content = %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "go", "go")); !os.IsNotExist(err) {
		t.Fatalf("hoisted tree must not contain a nested go/ directory")
	}
}

// TestInstallTarGzipMultiTopLevelStaysFlat pins the hoist rule:
// only a tarball with exactly one top-level directory is hoisted.
// Anything else keeps its extracted layout.
func TestInstallTarGzipMultiTopLevelStaysFlat(t *testing.T) {
	dir := t.TempDir()
	archive := makeTarGzip(t, map[string]string{"bin/tool": "tool", "README.md": "docs"})
	spec := BinarySpec{Name: "tool", Version: "1.0.0", URL: "https://example.invalid/tool.tar.gz", SHA256: sha256Hex(archive), DestPath: filepath.Join(dir, "tool")}
	if err := InstallTarGzip(context.Background(), spec, fakeDownloader(archive, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(filepath.Join(dir, "tool", "bin", "tool")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(filepath.Join(dir, "tool", "README.md")); err != nil {
		t.Fatal(err)
	}
}

// TestInstallTarGzipFailedInstallKeepsOldTree pins the N5
// counterpart: a download/checksum failure must never destroy the
// toolchain that is already installed.
func TestInstallTarGzipFailedInstallKeepsOldTree(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "go")
	if err := os.MkdirAll(filepath.Join(dest, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "bin", "go"), []byte("working go"), 0o755); err != nil {
		t.Fatal(err)
	}
	bad := makeTarGzip(t, map[string]string{"go/bin/go": "tampered"})
	spec := BinarySpec{Name: "go", Version: "1.23.12", URL: "https://example.invalid/go.tar.gz", SHA256: sha256Hex([]byte("genuine")), DestPath: dest}
	if err := InstallTarGzip(context.Background(), spec, fakeDownloader(bad, nil)); err == nil {
		t.Fatal("checksum mismatch should fail")
	}
	got, err := os.ReadFile(filepath.Join(dest, "bin", "go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "working go" {
		t.Fatalf("failed install clobbered the working toolchain: %q", got)
	}
}

// TestInstallTarGzipReinstallReplacesOldTree: a successful
// reinstall replaces the old tree completely (stale files from the
// previous version do not survive).
func TestInstallTarGzipReinstallReplacesOldTree(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "go")
	archive := makeTarGzip(t, map[string]string{"go/bin/go": "new go"})
	spec := BinarySpec{Name: "go", Version: "1.23.12", URL: "https://example.invalid/go.tar.gz", SHA256: sha256Hex(archive), DestPath: dest}
	if err := InstallTarGzip(context.Background(), spec, fakeDownloader(archive, nil)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "stale.txt"), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := InstallTarGzip(context.Background(), spec, fakeDownloader(archive, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "stale.txt")); !os.IsNotExist(err) {
		t.Fatalf("stale file survived reinstall")
	}
	got, err := os.ReadFile(filepath.Join(dest, "bin", "go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new go" {
		t.Fatalf("reinstalled content = %q", got)
	}
}

func TestInstallTarGzipTraversalStaysInsideDest(t *testing.T) {
	dir := t.TempDir()
	archive := makeTarGzip(t, map[string]string{"../escape.txt": "evil"})
	spec := BinarySpec{Name: "go", Version: "1.22.4", URL: "https://example.invalid/go.tar.gz", SHA256: sha256Hex(archive), DestPath: filepath.Join(dir, "go"), AllowUnpinned: true}
	// The traversal entry is cleaned by filepath.Clean("/"+name), so it
	// lands inside the staging dir; assert it never escapes the dest dir.
	if err := InstallTarGzip(context.Background(), spec, fakeDownloader(archive, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "escape.txt")); !os.IsNotExist(err) {
		t.Fatalf("tar entry escaped the destination directory")
	}
}
