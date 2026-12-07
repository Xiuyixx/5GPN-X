package install

import (
	"fmt"
	"os"
	"os/exec"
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
// by bash -n / shellcheck, by TestInstallScriptPtyFlow (a real pty
// run of the interactive prompts, see testdata/pty_install_test.py),
// and by the behaviour tests the author runs by hand (refusal on an
// existing install, DOMAIN validation, git and no-git source fetch,
// SHA256 verification). There is no end-to-end install test: a real
// install needs a fresh server with a resolvable domain, which CI
// cannot provide.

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
// this order — domain (required), certificate email, Bot token
// (read visibly, confirmed masked), admin IDs (only when a token
// was given) — and passes them to the installer as env vars. Each
// question is a block (step header, explanation, `>` marker on its
// own line) printed on stderr with a plain read from /dev/tty, so
// the prompt and the typed input never share a line. The token is
// read with echo on (never read -p / read -s) so a typo can be
// spotted, and is printed in its confirmation and in the summary
// (the user asked 2026-12-08 that it not be hidden). There is deliberately no landing-node step: exits are added
// later in the Bot (user asked 2026-11-29). The admin ID is
// explained and a token without one is never silently discarded; a
// summary is shown before the install.
func TestInstallScriptPromptsInOrder(t *testing.T) {
	script := readInstallScript(t)
	// The domain is asked with prompt_block + read_line directly
	// (its answer must be validated before it is confirmed, so it
	// cannot go through ask_block, which confirms immediately);
	// the other three go through ask_block.
	prompts := []string{
		`prompt_block 1 4 "网关域名`,
		`ask_block 2 4 EMAIL "证书邮箱`,
		`ask_block 3 4 TG_BOT_TOKEN "Telegram Bot Token`,
		`ask_block 4 4 TG_ADMIN_IDS "Telegram 管理员 ID`,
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
	// The domain is read with a plain read in the main shell and the
	// value taken from READ_LINE_VALUE — never `$(read_line)`: a
	// read from /dev/tty inside a command substitution subshell
	// never returns under sudo's use_pty on the CI runner (CI
	// #696/#698/#700/#702 — a direct read works, a $(read_line)
	// blocks forever). The same holds for ask_block.
	if strings.Contains(script, "$(read_line)") {
		t.Fatal("install.sh must not read from /dev/tty inside $(...); call read_line as a statement and use READ_LINE_VALUE")
	}
	if strings.Contains(script, "$(ask_block") {
		t.Fatal("install.sh must not call ask_block inside $(...); call it as a statement and use ASK_BLOCK_VALUE")
	}
	if !strings.Contains(script, `DOMAIN="$READ_LINE_VALUE"`) {
		t.Fatal("install.sh must take the domain from READ_LINE_VALUE after a plain read_line call")
	}
	if !strings.Contains(script, `confirm_line "域名" "$DOMAIN"`) {
		t.Fatal("install.sh must confirm the domain once it is accepted")
	}
	// Prompts are printed as blocks on stderr and read with a plain
	// read from /dev/tty — never `read -p` (prompt display) and
	// never `read -s` (silence). The /dev/tty probe must not use
	// `exec ... 2>/dev/null`: exec with no command applies its
	// redirections to the shell, which would send stderr to
	// /dev/null for the rest of the script and swallow every
	// prompt (the bug that made the first interactive version show
	// no prompts at all on a real phone SSH session).
	if strings.Contains(script, "read -p") {
		t.Fatal("install.sh must not use read -p for prompts; print the block on stderr and use a plain read from /dev/tty")
	}
	if strings.Contains(script, "read -s") {
		t.Fatal("install.sh must not use read -s for the token")
	}
	if strings.Contains(script, "exec 9</dev/tty") {
		t.Fatal("install.sh must not probe /dev/tty with exec 9</dev/tty: it redirects stderr to /dev/null for the whole script")
	}
	// The Bot token is read visibly (user asked 2026-11-29): the
	// input echo stays on so a typo can be spotted while typing.
	// So the script must not silence the terminal with stty -echo.
	if strings.Contains(script, "stty -echo") {
		t.Fatal("install.sh must read the Bot token visibly; do not silence the terminal with stty -echo")
	}
	// The Bot token is read visibly (user asked 2026-11-29) and the
	// per-answer confirmation shows its value too (user asked
	// 2026-12-08 that it not be hidden), so a typo can be spotted
	// while typing and again in the confirmation; the pre-install
	// summary shows the token value itself as well so it can be
	// checked once more before the install starts.
	if strings.Contains(script, `ask_block 3 4 TG_BOT_TOKEN "Telegram Bot Token" "用于接收通知、管理网关（可留空跳过）" "" "silent"`) {
		t.Fatal("install.sh must not hide the Bot token in the per-answer confirmation")
	}
	if !strings.Contains(script, `printf '  Bot Token：%s\n' "$TG_BOT_TOKEN"`) {
		t.Fatal("install.sh must show the Bot token value in the pre-install summary")
	}
	// The admin ID is explained (what it is, where to get it); a
	// token without an admin ID is never silently discarded — the
	// script re-prompts, then asks explicitly whether to skip the
	// Bot (default No).
	for _, s := range []string{
		"@userinfobot",
		"没有管理员 ID，Bot 不会响应任何人",
		"确认跳过 Bot 配置",
		"确认丢弃 Token 并跳过 Bot 配置",
	} {
		if !strings.Contains(script, s) {
			t.Fatalf("install.sh does not explain/confirm the admin-ID flow: missing %q", s)
		}
	}
	// A summary of everything collected is shown before the install
	// starts, and the user confirms with one Enter.
	for _, s := range []string{"安装信息确认", "按回车开始安装，Ctrl+C 取消"} {
		if !strings.Contains(script, s) {
			t.Fatalf("install.sh does not show a pre-install summary: missing %q", s)
		}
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
	// The pre-flight probes must be hard-bounded: a slow resolver
	// stalled the install for 40s+ on CI (run #696). The public-IP
	// fetch is capped by curl --max-time and the resolver lookup by
	// `timeout 10`; a resolver timeout warns and continues — the
	// installer re-validates DNS — instead of dying or blocking.
	for _, s := range []string{
		"curl -fsS --max-time 10 https://api.ipify.org",
		"timeout 10 getent ahostsv4",
		"timeout 10 dig +short A",
		"LOOKUP_TIMED_OUT",
		"域名解析预检超时",
	} {
		if !strings.Contains(script, s) {
			t.Fatalf("install.sh does not bound the DNS pre-flight: missing %q", s)
		}
	}
}

// TestInstallScriptPtyFlow runs the committed pty test
// (testdata/pty_install_test.py), which drives the real install.sh
// exactly like the user does — the script on stdin through a pipe
// (like `curl | bash`), a pty as the terminal — and asserts the
// prompts are visible on the terminal, the Bot token never appears
// there, and the collected values are confirmed and summarised.
// It needs python3 and root (or passwordless sudo, as on the
// ubuntu CI runners); otherwise it skips with a clear reason.
// TestInstallScriptSourceDirUpdates pins the source-tree reuse rule:
// a leftover /opt/5gpn-source at another commit (e.g. from a manual
// install of main) must be updated to the pinned release commit,
// not rejected — the one-click install has to work on a server
// that already has a source tree. Only a dirty tree (uncommitted
// changes) or a non-git directory still refuses.
func TestInstallScriptSourceDirUpdates(t *testing.T) {
	script := readInstallScript(t)
	for _, s := range []string{
		`updating to pinned release commit $COMMIT`,
		`fetch --quiet --depth 1 origin "refs/tags/v$VERSION"`,
		`checkout --quiet "$COMMIT"`,
		`has uncommitted changes`,
	} {
		if !strings.Contains(script, s) {
			t.Fatalf("install.sh does not update a leftover source tree: missing %q", s)
		}
	}
	if strings.Contains(script, `not the pinned release commit $COMMIT; remove it (or set PGW_SRC_DIR to another path) and re-run`) {
		t.Fatal("install.sh must not refuse a git checkout at another commit; it updates it to the pinned commit")
	}
}

func TestInstallScriptPtyFlow(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("pty install test needs Linux /dev/ptmx")
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("pty install test needs python3")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	ptyTest := filepath.Join(root, "internal", "install", "testdata", "pty_install_test.py")
	cmd := exec.Command(py, ptyTest, filepath.Join(root, "install.sh"))
	out, err := cmd.CombinedOutput()
	if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 42 {
		t.Skipf("pty install test skipped: %s", strings.TrimSpace(string(out)))
	}
	if err != nil {
		t.Fatalf("pty install test failed: %v\n%s", err, out)
	}
	t.Logf("pty install test passed:\n%s", out)
}

// TestPtyReadFromTtyMinimal isolates the exact step that stalls on the
// GitHub runner (CI #696/#698): after the domain is typed, install.sh
// never prints the ✓ confirmation. It drives a minimal script through
// the same pty + sudo path (testdata/pty_minimal_test.py), doing the
// same read + grep validation + tr lowercasing as the domain loop, so
// the CI log shows which step blocks. If this passes on CI, the
// read/sudo/pty path works and the stall is specific to install.sh;
// if it fails, the read itself is the problem.
func TestPtyReadFromTtyMinimal(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("pty minimal test needs Linux /dev/ptmx")
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("pty minimal test needs python3")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	minTest := filepath.Join(root, "internal", "install", "testdata", "pty_minimal_test.py")
	cmd := exec.Command(py, minTest)
	out, err := cmd.CombinedOutput()
	if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 42 {
		t.Skipf("pty minimal test skipped: %s", strings.TrimSpace(string(out)))
	}
	if err != nil {
		t.Fatalf("pty minimal test failed: %v\n%s", err, out)
	}
	t.Logf("pty minimal test passed:\n%s", out)
}
