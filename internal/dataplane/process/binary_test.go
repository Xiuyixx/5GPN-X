package process

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSpecForPinsVersionAndHashes(t *testing.T) {
	amd64, err := SpecFor("amd64")
	if err != nil {
		t.Fatal(err)
	}
	if amd64.Version != "1.14.7" {
		t.Fatalf("version = %q, want 1.14.7", amd64.Version)
	}
	if amd64.SHA256 != "f75e976ec0159c7d4734708d66247303a3f5c923614aa37c5764bfd82e57b97a" {
		t.Fatalf("amd64 SHA256 mismatch: %s", amd64.SHA256)
	}
	if amd64.Size != 32006206 {
		t.Fatalf("amd64 size = %d, want 32006206", amd64.Size)
	}
	if amd64.URL != "https://github.com/SagerNet/sing-box/releases/download/v1.14.7/sing-box-1.14.7-linux-amd64.tar.gz" {
		t.Fatalf("amd64 URL = %s", amd64.URL)
	}
	arm64, err := SpecFor("arm64")
	if err != nil {
		t.Fatal(err)
	}
	if arm64.SHA256 != "281d1ac13395622b14c79db146403fdae6d16b1eb7ac421dfbc29e55a6e0d54a" {
		t.Fatalf("arm64 SHA256 mismatch: %s", arm64.SHA256)
	}
	if arm64.Size != 29416390 {
		t.Fatalf("arm64 size = %d, want 29416390", arm64.Size)
	}
	if _, err := SpecFor("riscv64"); err == nil {
		t.Fatalf("unpinned arch should fail closed")
	}
	if _, err := SpecFor("1.14.4"); err == nil {
		t.Fatalf("unknown arch/version should fail closed")
	}
}

func TestVerifyVersion(t *testing.T) {
	dir := t.TempDir()
	stub := writeStub(t, dir)
	if v, err := VerifyVersion(context.Background(), stub); err != nil || v != "1.14.7" {
		t.Fatalf("VerifyVersion = %q, %v", v, err)
	}
	t.Setenv("FAKE_VERSION", "1.14.4")
	if _, err := VerifyVersion(context.Background(), stub); err == nil || !strings.Contains(err.Error(), "version mismatch") {
		t.Fatalf("wrong version should fail with mismatch, got %v", err)
	}
	if _, err := VerifyVersion(context.Background(), filepath.Join(dir, "missing")); err == nil {
		t.Fatalf("missing binary should fail")
	}
}

func TestCheckConfig(t *testing.T) {
	dir := t.TempDir()
	stub := writeStub(t, dir)
	good := writeConfig(t, dir, "good.json", validConfig)
	if err := CheckConfig(context.Background(), stub, good); err != nil {
		t.Fatalf("good config should pass check: %v", err)
	}
	bad := writeConfig(t, dir, "bad.json", `{"BAD_CONFIG": true}`)
	err := CheckConfig(context.Background(), stub, bad)
	if err == nil || !strings.Contains(err.Error(), "invalid config") {
		t.Fatalf("bad config should fail carrying sing-box output, got %v", err)
	}
	if err := CheckConfig(context.Background(), stub, filepath.Join(dir, "nope.json")); err == nil {
		t.Fatalf("missing config should fail check")
	}
}

func fakeDownloader(content []byte, err error) Downloader {
	return func(ctx context.Context, url, dest string) error {
		if err != nil {
			return err
		}
		return os.WriteFile(dest, content, 0o600)
	}
}

func TestInstallSuccess(t *testing.T) {
	dir := t.TempDir()
	stubBytes := []byte(fakeSingBoxScript)
	archive := makeTarball(t, map[string]struct {
		content []byte
		mode    int64
	}{
		"sing-box":     {content: stubBytes, mode: 0o755},
		"libcronet.so": {content: []byte("fake lib"), mode: 0o644},
		"LICENSE":      {content: []byte("GPL-3.0"), mode: 0o644},
	})
	// The test tarball is not the real release: override the pinned
	// size/hash for this arch so Install's guards are exercised
	// with the tarball's own values instead of the release ones.
	arch := "amd64"
	origSize := TarballSize[arch]
	origSHA := SHA256[arch]
	TarballSize[arch] = int64(len(archive))
	SHA256[arch] = sha256Hex(archive)
	t.Cleanup(func() { TarballSize[arch] = origSize; SHA256[arch] = origSHA })

	dest := filepath.Join(dir, "bin", "sing-box")
	if err := Install(context.Background(), arch, dest, fakeDownloader(archive, nil)); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if v, err := VerifyVersion(context.Background(), dest); err != nil || v != "1.14.7" {
		t.Fatalf("installed binary version = %q, %v", v, err)
	}
	// U6: libcronet.so ships in the tarball but is NOT installed —
	// the CGO-disabled sing-box binary never loads it, so it must
	// not be left on the host.
	if _, err := os.Stat(filepath.Join(dir, "bin", "libcronet.so")); !os.IsNotExist(err) {
		t.Fatalf("companion libcronet.so must not be installed: %v", err)
	}
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("installed mode = %o, want 0755", info.Mode().Perm())
	}
}

func TestInstallChecksumMismatchKeepsOldBinary(t *testing.T) {
	dir := t.TempDir()
	archive := makeTarball(t, map[string]struct {
		content []byte
		mode    int64
	}{"sing-box": {content: []byte(fakeSingBoxScript), mode: 0o755}})
	arch := "amd64"
	origSize := TarballSize[arch]
	origSHA := SHA256[arch]
	TarballSize[arch] = int64(len(archive))
	SHA256[arch] = sha256Hex([]byte("genuine"))
	t.Cleanup(func() { TarballSize[arch] = origSize; SHA256[arch] = origSHA })

	dest := filepath.Join(dir, "bin", "sing-box")
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		t.Fatal(err)
	}
	old := []byte("previous good binary")
	if err := os.WriteFile(dest, old, 0o755); err != nil {
		t.Fatal(err)
	}
	err := Install(context.Background(), arch, dest, fakeDownloader(archive, nil))
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch, got %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(old) {
		t.Fatalf("checksum failure clobbered the installed binary")
	}
}

func TestInstallSizeMismatch(t *testing.T) {
	dir := t.TempDir()
	archive := makeTarball(t, map[string]struct {
		content []byte
		mode    int64
	}{"sing-box": {content: []byte(fakeSingBoxScript), mode: 0o755}})
	arch := "amd64"
	origSize := TarballSize[arch]
	origSHA := SHA256[arch]
	TarballSize[arch] = int64(len(archive)) + 1
	SHA256[arch] = sha256Hex(archive)
	t.Cleanup(func() { TarballSize[arch] = origSize; SHA256[arch] = origSHA })

	err := Install(context.Background(), arch, filepath.Join(dir, "sing-box"), fakeDownloader(archive, nil))
	if err == nil || !strings.Contains(err.Error(), "size mismatch") {
		t.Fatalf("expected size mismatch, got %v", err)
	}
}

func TestInstallDownloadFailureCreatesNothing(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "sing-box")
	err := Install(context.Background(), "amd64", dest, fakeDownloader(nil, errTestNetworkDown))
	if err == nil || !strings.Contains(err.Error(), "download") {
		t.Fatalf("expected download failure, got %v", err)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("failed download left a destination file")
	}
}

var errTestNetworkDown = errString("network down")

type errString string

func (e errString) Error() string { return string(e) }

// InstalledVersion reports whatever version the binary has — no
// lock check. The Bot's sing-box auto-upgrade reads it to decide
// whether the latest release is newer.
func TestInstalledVersion(t *testing.T) {
	dir := t.TempDir()
	stub := writeStub(t, dir)
	if v, err := InstalledVersion(context.Background(), stub); err != nil || v != "1.14.7" {
		t.Fatalf("InstalledVersion = %q, %v", v, err)
	}
	t.Setenv("FAKE_VERSION", "1.14.8")
	if v, err := InstalledVersion(context.Background(), stub); err != nil || v != "1.14.8" {
		t.Fatalf("InstalledVersion with FAKE_VERSION=1.14.8 = %q, %v", v, err)
	}
	if _, err := InstalledVersion(context.Background(), filepath.Join(dir, "missing")); err == nil {
		t.Fatalf("missing binary should fail")
	}
}

func TestVerifyVersionFor(t *testing.T) {
	dir := t.TempDir()
	stub := writeStub(t, dir)
	if v, err := VerifyVersionFor(context.Background(), stub, "1.14.7"); err != nil || v != "1.14.7" {
		t.Fatalf("VerifyVersionFor 1.14.7 = %q, %v", v, err)
	}
	if _, err := VerifyVersionFor(context.Background(), stub, "1.14.8"); err == nil || !strings.Contains(err.Error(), "version mismatch") {
		t.Fatalf("wrong wanted version should fail with mismatch, got %v", err)
	}
}

// InstallVersion installs an arbitrary (unpinned) sing-box version:
// the Bot's auto-upgrade path. The tarball comes from the official
// GitHub release URL and the staged binary must report the
// requested version.
func TestInstallVersionSuccess(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FAKE_VERSION", "1.14.8")
	archive := makeTarball(t, map[string]struct {
		content []byte
		mode    int64
	}{"sing-box": {content: []byte(fakeSingBoxScript), mode: 0o755}})
	var gotURL string
	dl := func(ctx context.Context, url, dest string) error {
		gotURL = url
		return os.WriteFile(dest, archive, 0o600)
	}
	dest := filepath.Join(dir, "bin", "sing-box")
	wantURL := "https://github.com/SagerNet/sing-box/releases/download/v1.14.8/sing-box-1.14.8-linux-amd64.tar.gz"
	if err := InstallVersion(context.Background(), "1.14.8", "amd64", dest, dl, wantURL); err != nil {
		t.Fatalf("InstallVersion: %v", err)
	}
	if gotURL != wantURL {
		t.Fatalf("download URL = %q, want %q", gotURL, wantURL)
	}
	if v, err := InstalledVersion(context.Background(), dest); err != nil || v != "1.14.8" {
		t.Fatalf("installed binary version = %q, %v", v, err)
	}
}

func TestInstallVersionMismatchKeepsOldBinary(t *testing.T) {
	dir := t.TempDir()
	// The tarball's stub reports 1.14.7, but 1.14.8 was requested.
	archive := makeTarball(t, map[string]struct {
		content []byte
		mode    int64
	}{"sing-box": {content: []byte(fakeSingBoxScript), mode: 0o755}})
	dest := filepath.Join(dir, "bin", "sing-box")
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		t.Fatal(err)
	}
	old := []byte("previous good binary")
	if err := os.WriteFile(dest, old, 0o755); err != nil {
		t.Fatal(err)
	}
	err := InstallVersion(context.Background(), "1.14.8", "amd64", dest, fakeDownloader(archive, nil), "https://example.com/sing-box-1.14.8.tar.gz")
	if err == nil || !strings.Contains(err.Error(), "version verification") {
		t.Fatalf("expected version verification failure, got %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(old) {
		t.Fatalf("version failure clobbered the installed binary")
	}
}

func TestInstallVersionBadVersion(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{"v1.14.8", "1.14", "latest", "1.14.8/../../etc", ""} {
		called := false
		dl := func(ctx context.Context, url, dest string) error {
			called = true
			return nil
		}
		err := InstallVersion(context.Background(), bad, "amd64", filepath.Join(dir, "sing-box"), dl, "https://example.com/sing-box.tar.gz")
		if err == nil || !strings.Contains(err.Error(), "invalid sing-box version") {
			t.Fatalf("InstallVersion(%q) = %v, want invalid-version error", bad, err)
		}
		if called {
			t.Fatalf("InstallVersion(%q) downloaded before validating the version", bad)
		}
	}
}
