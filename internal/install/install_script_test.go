package install

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/version"
)

// The one-click installer (install.sh at the repo root) pins the
// release it installs from. These tests keep the script and the Go
// self-update backend (updater.go) from silently drifting apart:
// the tarball / checksums names, the repo, and the version the
// script installs must match what the updater expects for the same
// tag, and the pinned commit must be a complete 40-hex SHA.
//
// The script is the only shell entry point; its logic is exercised
// by bash -n / shellcheck and by the behaviour tests the author
// runs by hand (refusal on an existing install, DOMAIN validation,
// git and no-git source fetch, SHA256 verification). There is no
// end-to-end install test: a real install needs a fresh server with
// a resolvable domain, which CI cannot provide.

func readInstallScript(t *testing.T) string {
	t.Helper()
	// internal/install/<this file> -> repo root is two levels up.
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "install.sh"))
	if err != nil {
		t.Fatalf("read install.sh: %v (run go test from the repo root or a package dir)", err)
	}
	return string(data)
}

func scriptConst(t *testing.T, script, name string) string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(name) + `="([^"]*)"$`)
	m := re.FindStringSubmatch(script)
	if m == nil {
		t.Fatalf("install.sh does not pin %s as NAME=\"value\"", name)
	}
	return m[1]
}

func TestInstallScriptVersionMatches(t *testing.T) {
	script := readInstallScript(t)
	if got := scriptConst(t, script, "VERSION"); got != version.Version {
		t.Fatalf("install.sh VERSION = %q, want the repo version %q (bump both together)", got, version.Version)
	}
}

func TestInstallScriptCommitIsFullSHA(t *testing.T) {
	script := readInstallScript(t)
	commit := scriptConst(t, script, "COMMIT")
	if !commitRe.MatchString(commit) {
		t.Fatalf("install.sh COMMIT = %q, want a complete 40-hex SHA (the commit tag v%s points to)", commit, version.Version)
	}
}

func TestInstallScriptRepoMatches(t *testing.T) {
	script := readInstallScript(t)
	if got := scriptConst(t, script, "REPO"); got != Repo {
		t.Fatalf("install.sh REPO = %q, want %q", got, Repo)
	}
}

// TestInstallScriptAssetNamesMatchUpdater pins the script's release
// layout to assetNames: the tarball the script downloads for an
// arch and the checksums file must be exactly the names the
// updater looks for in the same release.
func TestInstallScriptAssetNamesMatchUpdater(t *testing.T) {
	script := readInstallScript(t)
	ver := scriptConst(t, script, "VERSION")
	tag := "v" + ver

	// The script builds the names from templates, not literals:
	// TARBALL="5gpn-x-$VERSION-linux-$ARCH.tar.gz" and
	// CHECKSUMS="5gpn-x-$VERSION-checksums.txt".
	if !strings.Contains(script, `TARBALL="5gpn-x-$VERSION-linux-$ARCH.tar.gz"`) {
		t.Fatal("install.sh does not build the tarball name as 5gpn-x-$VERSION-linux-$ARCH.tar.gz")
	}
	if !strings.Contains(script, `CHECKSUMS="5gpn-x-$VERSION-checksums.txt"`) {
		t.Fatal("install.sh does not build the checksums name as 5gpn-x-$VERSION-checksums.txt")
	}

	// For the arch this test runs on, the template must expand to
	// exactly what the updater expects for the same tag.
	tarball, checksums := assetNames(tag)
	wantTarball := fmt.Sprintf("5gpn-x-%s-linux-%s.tar.gz", ver, runtime.GOARCH)
	if tarball != wantTarball {
		t.Fatalf("assetNames(%q) tarball = %q, want %q", tag, tarball, wantTarball)
	}
	wantChecksums := fmt.Sprintf("5gpn-x-%s-checksums.txt", ver)
	if checksums != wantChecksums {
		t.Fatalf("assetNames(%q) checksums = %q, want %q", tag, checksums, wantChecksums)
	}

	// The release download base URL the script uses must be the
	// standard GitHub Releases download URL for this repo + tag.
	if !strings.Contains(script, `BASE_URL="https://github.com/$REPO/releases/download/v$VERSION"`) {
		t.Fatal("install.sh does not download from https://github.com/$REPO/releases/download/v$VERSION")
	}
}

// TestInstallScriptArchMap covers both supported CPU arches: the
// script must map the machine name to the Go arch the release
// tarballs are built for, and refuse anything else.
func TestInstallScriptArchMap(t *testing.T) {
	script := readInstallScript(t)
	for _, arch := range []string{"amd64", "arm64"} {
		if !strings.Contains(script, arch) {
			t.Fatalf("install.sh does not mention arch %q", arch)
		}
	}
	if !strings.Contains(script, "unsupported CPU architecture") {
		t.Fatal("install.sh does not fail clearly on an unsupported architecture")
	}
	if !strings.Contains(script, `x86_64|amd64) ARCH="amd64"`) {
		t.Fatal("install.sh does not map x86_64/amd64 to amd64")
	}
	if !strings.Contains(script, `aarch64|arm64) ARCH="arm64"`) {
		t.Fatal("install.sh does not map aarch64/arm64 to arm64")
	}
}

// TestInstallScriptPromptsInOrder pins the interactive interface
// (5gpn-next style): the script asks for the install inputs in
// this order — domain (required), certificate email, landing-node
// link, Bot token (silent), admin IDs (only when a token was
// given) — and passes them to the installer as env vars. The token
// prompt must be silent, and the token must never be echoed.
func TestInstallScriptPromptsInOrder(t *testing.T) {
	script := readInstallScript(t)
	prompts := []string{
		`ask DOMAIN "网关域名`,
		`ask EMAIL "证书邮箱`,
		`ask PGW_NODE "落地节点链接`,
		`ask TG_BOT_TOKEN "Telegram Bot Token`,
		`ask TG_ADMIN_IDS "你的 Telegram 数字 ID`,
	}
	prev := -1
	for _, p := range prompts {
		i := strings.Index(script, p)
		if i < 0 {
			t.Fatalf("install.sh does not prompt %q", p)
		}
		if i <= prev {
			t.Fatalf("install.sh prompts out of order at %q", p)
		}
		prev = i
	}
	// The Bot token is read silently (no echo) and only a masked
	// confirmation is printed — the token value must never appear
	// in an info/echo line.
	if !strings.Contains(script, `ask TG_BOT_TOKEN "Telegram Bot Token（可留空跳过，装完后也可在 Bot 里配置）" "" silent`) {
		t.Fatal("install.sh must read the Bot token silently")
	}
	if !strings.Contains(script, "Bot Token 已填写（已隐藏显示）") {
		t.Fatal("install.sh must confirm the token without printing it")
	}
	// The installer invocation must pass every collected value.
	for _, v := range []string{"PGW_NODE=", "TG_BOT_TOKEN=", "TG_ADMIN_IDS="} {
		if !strings.Contains(script, v) {
			t.Fatalf("install.sh does not pass %q to the installer", v)
		}
	}
	// Non-interactive mode: FGPN_NONINTERACTIVE=1 skips prompts,
	// and a missing DOMAIN fails with a clear message instead of
	// hanging on input that can never arrive.
	if !strings.Contains(script, "FGPN_NONINTERACTIVE") {
		t.Fatal("install.sh does not honour FGPN_NONINTERACTIVE")
	}
	if !strings.Contains(script, "DOMAIN is not set; run interactively or re-run with DOMAIN set") {
		t.Fatal("install.sh does not fail clearly on a missing DOMAIN in non-interactive mode")
	}
	// The domain must resolve (pre-flight) and a mismatched
	// resolution asks before continuing.
	if !strings.Contains(script, "仍要继续？[y/N]") {
		t.Fatal("install.sh does not confirm when the domain resolves to another IP")
	}
}
