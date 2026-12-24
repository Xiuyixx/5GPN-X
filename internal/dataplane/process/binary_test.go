package process

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSpecForPinsVersionAndHashes(t *testing.T) {
	for _, tc := range []struct {
		arch, asset, digest string
		size                int64
	}{
		{"amd64", "mihomo-linux-amd64-compatible-v1.19.35.gz", "798912cbd19709af3851cfa774870c60750f6475d78dbf3379b56c68cd81ed6f", 22782316},
		{"arm64", "mihomo-linux-arm64-v1.19.35.gz", "c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94", 20698645},
	} {
		s, err := SpecFor(tc.arch)
		if err != nil || s.Version != "1.19.35" || s.Arch != tc.arch || s.URL != "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/"+tc.asset || s.FileName() != tc.asset || s.SHA256 != tc.digest || s.Size != tc.size {
			t.Fatalf("SpecFor(%s) = %+v, %v", tc.arch, s, err)
		}
	}
	if _, err := SpecFor("riscv64"); err == nil {
		t.Fatal("unsupported architecture accepted")
	}
}

const mihomoCLI = `#!/bin/sh
if [ "$#" = 1 ] && [ "$1" = -v ]; then
 echo "Mihomo Meta v${FAKE_MIHOMO_VERSION:-1.19.35} linux amd64 with go1.26.12"
 exit 0
fi
if [ "$#" = 3 ] && [ "$1" = -t ] && [ "$2" = -f ]; then
 [ "$3" = 'valid config.yaml' ] && exit 0
 echo 'invalid config' >&2
fi
exit 1
`

func TestMihomoCLI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mihomo")
	if err := os.WriteFile(path, []byte(mihomoCLI), 0755); err != nil {
		t.Fatal(err)
	}
	if v, err := VerifyVersion(nil, path); err != nil || v != "1.19.35" {
		t.Fatal(v, err)
	}
	t.Setenv("FAKE_MIHOMO_VERSION", "1.19.36")
	if v, err := InstalledVersion(nil, path); err != nil || v != "1.19.36" {
		t.Fatal(v, err)
	}
	if _, err := VerifyVersion(nil, path); err == nil {
		t.Fatal("version mismatch accepted")
	}
	t.Setenv("FAKE_MIHOMO_VERSION", "1.19.35-beta")
	if _, err := InstalledVersion(nil, path); err == nil {
		t.Fatal("prerelease accepted as stable")
	}
	if err := CheckConfig(nil, path, "valid config.yaml"); err != nil {
		t.Fatal(err)
	}
	if err := CheckConfig(nil, path, "bad.yaml"); err == nil || !strings.Contains(err.Error(), "invalid config") {
		t.Fatal(err)
	}
}

func mihomoGzip(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	if _, err := gz.Write([]byte(mihomoCLI)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
func fakeDownloader(data []byte) Downloader {
	return func(_ context.Context, _, dest string) error { return os.WriteFile(dest, data, 0600) }
}
func sha256Hex(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func TestMihomoPinnedInstall(t *testing.T) {
	data := mihomoGzip(t)
	spec, _ := SpecFor("amd64")
	t.Cleanup(func() { SHA256["amd64"], GzipSize["amd64"] = spec.SHA256, spec.Size })
	SHA256["amd64"], GzipSize["amd64"] = sha256Hex(data), int64(len(data))
	dest := filepath.Join(t.TempDir(), "bin", "mihomo")
	if err := Install(nil, "amd64", dest, fakeDownloader(data)); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(dest); err != nil || st.Mode().Perm() != 0755 {
		t.Fatal(st, err)
	}
	if err := InstallVersion(nil, "1.19.35", "amd64", dest, fakeDownloader(data), spec.URL); err != nil {
		t.Fatal(err)
	}
	if err := Install(nil, "amd64", dest, fakeDownloader(data[:10])); err == nil || !strings.Contains(err.Error(), "size mismatch") {
		t.Fatal(err)
	}
	data[0] ^= 1
	if err := Install(nil, "amd64", dest, fakeDownloader(data)); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatal(err)
	}
	if _, err := VerifyVersion(nil, dest); err != nil {
		t.Fatal(err)
	}
}

const nextURL = "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-linux-amd64-compatible-v1.19.36.gz"

func TestMihomoRejectsUntrustedMetadata(t *testing.T) {
	never := func(context.Context, string, string) error {
		t.Fatal("downloaded before validating metadata")
		return nil
	}
	dest := filepath.Join(t.TempDir(), "mihomo")
	hash := strings.Repeat("a", 64)
	if err := InstallVersion(nil, "1.19.36", "amd64", dest, never, nextURL); err == nil {
		t.Fatal("unpinned legacy install accepted")
	}
	for _, tc := range []struct{ version, arch, url, digest string }{
		{"1.19.36", "amd64", nextURL, ""}, {"1.19.36", "amd64", nextURL, "sha256:xyz"}, {"1.19.36", "arm64", nextURL, hash}, {"1.19.36", "amd64", nextURL + "?x=.gz", hash}, {"1.19.36", "amd64", strings.Replace(nextURL, "MetaCubeX", "wrong", 1), hash}, {"1.19.37", "amd64", nextURL, hash}, {"../1.19.36", "amd64", nextURL, hash}, {"1.19.35", "amd64", ReleaseBase + "/" + MihomoAMD64Asset, hash},
	} {
		if err := InstallVersionVerified(nil, tc.version, tc.arch, dest, never, tc.url, tc.digest); err == nil {
			t.Errorf("accepted %+v", tc)
		}
	}
}

func TestMihomoVerifiedUpgrade(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "mihomo")
	if err := os.WriteFile(dest, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	data := mihomoGzip(t)
	truncated := data[:len(data)-1]
	digest := "sha256:" + sha256Hex(data)
	for _, tc := range []struct {
		data           []byte
		digest, reason string
	}{{data, strings.Repeat("0", 64), "checksum mismatch"}, {truncated, sha256Hex(truncated), "unexpected EOF"}, {data, digest, "version mismatch"}} {
		if err := InstallVersionVerified(nil, "1.19.36", "amd64", dest, fakeDownloader(tc.data), nextURL, tc.digest); err == nil || !strings.Contains(err.Error(), tc.reason) {
			t.Fatal(tc.reason, err)
		}
		if b, err := os.ReadFile(dest); err != nil || string(b) != "old" {
			t.Fatal("old binary damaged", err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
			t.Fatal("staging files leaked", entries, err)
		}
	}
	t.Setenv("FAKE_MIHOMO_VERSION", "1.19.36")
	if err := InstallVersionVerified(nil, "1.19.36", "amd64", dest, fakeDownloader(data), nextURL, digest); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyVersionFor(nil, dest, "1.19.36"); err != nil {
		t.Fatal(err)
	}
}

func TestMihomoLocalRelease(t *testing.T) {
	archive := os.Getenv("MIHOMO_TEST_GZIP")
	if archive == "" {
		t.Skip("set MIHOMO_TEST_GZIP to the native official .gz asset")
	}
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	dest := filepath.Join(dir, "mihomo")
	config := filepath.Join(dir, "config.yaml")
	if err := Install(nil, "", dest, fakeDownloader(data)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte("rules:\n  - MATCH,DIRECT\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CheckConfig(nil, dest, config); err != nil {
		t.Fatal(err)
	}
}
