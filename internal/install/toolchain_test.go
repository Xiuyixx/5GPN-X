package install

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/service"
)

// The installer downloads the Go toolchain (~70MB) and sing-box
// (~30MB) on the host's link, which can be as slow as ~35KB/s —
// 70MB needs ~35 minutes there. The download timeout must be
// generous enough to let a merely-slow download finish, not the
// 120s default that would kill it after ~4MB.
func TestInstallDownloadTimeoutIsGenerous(t *testing.T) {
	if installDownloadTimeout < 30*time.Minute {
		t.Fatalf("installDownloadTimeout = %v, want at least 30m", installDownloadTimeout)
	}
}

// runStreaming must keep the captured output in the error when the
// command fails (the caller wraps it with the step name), so a
// failed apt run still shows what apt said.
func TestRunStreamingKeepsOutputOnFailure(t *testing.T) {
	cmd := exec.Command("sh", "-c", "echo apt-said-no; exit 3")
	if err := runStreaming(cmd); err == nil {
		t.Fatal("runStreaming should fail when the command fails")
	} else if !strings.Contains(err.Error(), "apt-said-no") {
		t.Fatalf("runStreaming error = %v, want it to contain the captured output", err)
	}
}

func TestRunStreamingSucceedsSilently(t *testing.T) {
	cmd := exec.Command("sh", "-c", "exit 0")
	if err := runStreaming(cmd); err != nil {
		t.Fatalf("runStreaming should succeed when the command succeeds: %v", err)
	}
}

// TestGoVersionAtLeast pins the version comparison used by
// ensureGoToolchain (D29): a toolchain older than the lock must be
// replaced, an equal or newer one trusted.
func TestInstallProgressLinesHaveNoSlowLinkNag(t *testing.T) {
	// The installer prints a short progress line before each long
	// silent phase (apt, Go download, sing-box download) so a slow
	// install does not look stuck — but it must NOT nag the user
	// with "慢链路可能要等很久，请勿中断" (the user asked on
	// 2026-12-08 to drop that reminder; the progress line alone is
	// enough). Pin the wording here so it cannot creep back.
	data, err := os.ReadFile("installer.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"正在安装系统包（apt-get update + install）…",
		"正在下载 Go ",
		"（约 70MB）…",
		"正在下载 sing-box（约 30MB）…",
	} {
		if !strings.Contains(src, want) {
			t.Fatalf("installer.go is missing progress line %q", want)
		}
	}
	if strings.Contains(src, "慢链路可能要等很久") {
		t.Fatal("installer.go still nags about a slow link; drop that reminder")
	}
}

func TestGoVersionAtLeast(t *testing.T) {
	cases := []struct {
		out  string
		want string
		ok   bool
	}{
		{"go version go1.23.12 linux/amd64", "1.23.12", true},
		{"go version go1.23.11 linux/amd64", "1.23.12", false},
		{"go version go1.24.0 linux/amd64", "1.23.12", true},
		{"go version go1.26.0 linux/amd64", "1.23.12", true},
		{"go version go1.22.4 linux/amd64", "1.23.12", false},
		{"go version go1.23 linux/amd64", "1.23.12", false}, // no patch = .0
		{"go version devel go1.24-abc linux/amd64", "1.23.12", true},
		{"garbage", "1.23.12", false},
		{"", "1.23.12", false},
	}
	for _, tc := range cases {
		if got := goVersionAtLeast(tc.out, tc.want); got != tc.ok {
			t.Errorf("goVersionAtLeast(%q, %q) = %v, want %v", tc.out, tc.want, got, tc.ok)
		}
	}
}

// TestGoToolchainVersionsAgree pins the two lock sites to the same
// version (D29): the installer lock and the service lock must agree,
// and the locked version must have a pinned SHA256 spec, or installs
// fail closed in GoToolchainSpec.
func TestGoToolchainVersionsAgree(t *testing.T) {
	if DefaultGoToolchainVersion != service.GoToolchainVersion {
		t.Fatalf("install lock %q != service lock %q",
			DefaultGoToolchainVersion, service.GoToolchainVersion)
	}
	if _, err := service.GoToolchainSpec(DefaultGoToolchainVersion, runtime.GOARCH); err != nil {
		t.Fatalf("no pinned spec for locked go %s/%s: %v",
			DefaultGoToolchainVersion, runtime.GOARCH, err)
	}
}

// snapshotProfileGo records /etc/profile.d/go.sh so a test that
// triggers ensureGoToolchain's install path can restore it:
// the installer writes that login-shell convenience file for real
// (best effort), and tests must not leave it behind — or delete a
// pre-existing one.
func snapshotProfileGo(t *testing.T) (restore func()) {
	t.Helper()
	const path = "/etc/profile.d/go.sh"
	before, err := os.ReadFile(path)
	existed := err == nil
	return func() {
		if existed {
			_ = os.WriteFile(path, before, 0o644)
		} else {
			_ = os.Remove(path)
		}
	}
}

// TestEnsureGoToolchainVersionCheck pins ensureGoToolchain (D29): a
// go >= the lock is trusted (no download, so offline installs work),
// while a stale go, a missing go, or an unparseable `go version`
// all trigger the locked-toolchain install.
func TestEnsureGoToolchainVersionCheck(t *testing.T) {
	ctx := context.Background()
	restore := snapshotProfileGo(t)
	defer restore()

	// A go >= the lock is trusted: no toolchain install.
	fx := testInstaller(t)
	if err := fx.ins.ensureGoToolchain(ctx); err != nil {
		t.Fatalf("ensureGoToolchain (go 1.23.12 on PATH): %v", err)
	}
	if idx := eventIndex(*fx.events, "go-toolchain"); idx >= 0 {
		t.Fatalf("up-to-date go must not trigger a toolchain install: %v", *fx.events)
	}

	// A stale go (1.22.4, the old lock) triggers the install: it
	// cannot build a go 1.23 module without a toolchain download.
	fx2 := testInstaller(t)
	fx2.ins.RunCmd = func(ctx context.Context, name string, args ...string) (string, error) {
		if strings.HasSuffix(name, "/go") {
			return "go version go1.22.4 linux/amd64", nil
		}
		return "", nil
	}
	if err := fx2.ins.ensureGoToolchain(ctx); err != nil {
		t.Fatalf("ensureGoToolchain (go 1.22.4 on PATH): %v", err)
	}
	if idx := eventIndex(*fx2.events, "go-toolchain"); idx < 0 {
		t.Fatalf("stale go must trigger a toolchain install: %v", *fx2.events)
	}

	// No go at all triggers the install as well.
	fx3 := testInstaller(t)
	fx3.ins.LookPath = func(name string) (string, error) {
		return "", fmt.Errorf("exec: %q not found", name)
	}
	if err := fx3.ins.ensureGoToolchain(ctx); err != nil {
		t.Fatalf("ensureGoToolchain (no go on PATH): %v", err)
	}
	if idx := eventIndex(*fx3.events, "go-toolchain"); idx < 0 {
		t.Fatalf("missing go must trigger a toolchain install: %v", *fx3.events)
	}

	// An unparseable `go version` is not trusted either.
	fx4 := testInstaller(t)
	fx4.ins.RunCmd = func(ctx context.Context, name string, args ...string) (string, error) {
		return "not a go version", nil
	}
	if err := fx4.ins.ensureGoToolchain(ctx); err != nil {
		t.Fatalf("ensureGoToolchain (unparseable version): %v", err)
	}
	if idx := eventIndex(*fx4.events, "go-toolchain"); idx < 0 {
		t.Fatalf("unparseable go version must trigger a toolchain install: %v", *fx4.events)
	}
}

// TestEnsureGoToolchainKeepsInstalledToolchain pins the N5 fix:
// a usable toolchain at GoToolchainDir is kept even when no go is
// on PATH (a non-interactive SSH run). The 1.2.0 acceptance
// destroyed /usr/local/go in exactly this situation and then
// failed at `go build`.
func TestEnsureGoToolchainKeepsInstalledToolchain(t *testing.T) {
	ctx := context.Background()
	restore := snapshotProfileGo(t)
	defer restore()

	fx := testInstaller(t)
	// A working toolchain installed at GoToolchainDir, as the
	// acceptance host had; GoBinaryPath only returns it when the
	// file exists and is executable.
	goBin := filepath.Join(fx.ins.Paths.GoToolchainDir, "bin", "go")
	if err := os.MkdirAll(filepath.Dir(goBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(goBin, []byte("#!/bin/sh\necho 'go version go1.23.12 linux/amd64'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// No go on PATH at all.
	fx.ins.LookPath = func(name string) (string, error) {
		return "", fmt.Errorf("exec: %q not found", name)
	}
	if err := fx.ins.ensureGoToolchain(ctx); err != nil {
		t.Fatalf("ensureGoToolchain (usable toolchain installed, no go on PATH): %v", err)
	}
	if idx := eventIndex(*fx.events, "go-toolchain"); idx >= 0 {
		t.Fatalf("installed usable toolchain must not trigger a reinstall: %v", *fx.events)
	}
}

// TestVerifyGoToolchainFailsClosed pins the N5 fail-closed rule: a
// `go version` that cannot be determined (or is older than the
// lock) is an error, never a "Go version: unknown" success line.
func TestVerifyGoToolchainFailsClosed(t *testing.T) {
	ctx := context.Background()
	fx := testInstaller(t)
	fx.ins.RunCmd = func(ctx context.Context, name string, args ...string) (string, error) {
		if strings.HasSuffix(name, "/go") {
			return "not a go version", nil
		}
		return "", nil
	}
	if ver, err := fx.ins.verifyGoToolchain(ctx); err == nil {
		t.Fatalf("verifyGoToolchain(unparseable) = %q, want error", ver)
	}
	fx2 := testInstaller(t)
	fx2.ins.RunCmd = func(ctx context.Context, name string, args ...string) (string, error) {
		if strings.HasSuffix(name, "/go") {
			return "go version go1.22.4 linux/amd64", nil
		}
		return "", nil
	}
	if ver, err := fx2.ins.verifyGoToolchain(ctx); err == nil {
		t.Fatalf("verifyGoToolchain(stale) = %q, want error", ver)
	}

	fx3 := testInstaller(t)
	if ver, err := fx3.ins.verifyGoToolchain(ctx); err != nil {
		t.Fatalf("verifyGoToolchain(go 1.23.12 on PATH) = %q, %v", ver, err)
	} else if !strings.Contains(ver, "go1.23.12") {
		t.Fatalf("verifyGoToolchain = %q, want go1.23.12", ver)
	}
}

// TestStageDependenciesFailsWhenGoVersionUnknown is the N5
// end-to-end check: when the toolchain version cannot be
// determined, the dependency stage aborts instead of reporting
// success and failing later at `go build`.
func TestStageDependenciesFailsWhenGoVersionUnknown(t *testing.T) {
	ctx := context.Background()
	restore := snapshotProfileGo(t)
	defer restore()

	fx := testInstaller(t)
	fx.ins.RunCmd = func(ctx context.Context, name string, args ...string) (string, error) {
		if strings.HasSuffix(name, "/go") {
			return "not a go version", nil
		}
		if name == "certbot" {
			return "Certbot 2.0.0", nil
		}
		return "", nil
	}
	var buf strings.Builder
	if err := fx.ins.StageDependencies(ctx, &buf); err == nil {
		t.Fatal("StageDependencies should fail when the go version cannot be determined")
	} else if !strings.Contains(err.Error(), "go toolchain") {
		t.Fatalf("StageDependencies error = %v, want a go-toolchain error", err)
	}
	if !strings.Contains(buf.String(), "Go toolchain ready") {
		t.Fatalf("stage log should show the toolchain step ran: %q", buf.String())
	}
}

// TestInstallUnitsCreatesRuntimeDirs pins defect 1: installUnits
// creates the Bot state dir and the sing-box log dir the gateway
// unit declares writable. Without them the unit fails with
// status=226/NAMESPACE and restarts forever.
func TestInstallUnitsCreatesRuntimeDirs(t *testing.T) {
	ctx := context.Background()
	fx := testInstaller(t)
	if err := fx.ins.installUnits(ctx); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{fx.ins.Paths.StateDir, fx.ins.SingBox.LogDir} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("runtime dir %s missing after installUnits: %v", dir, err)
		}
		if !info.IsDir() {
			t.Fatalf("runtime dir %s is not a directory", dir)
		}
	}
}

// TestDefaultGoBuilderSetsGoToolchainLocal pins DefaultGoBuilder
// (D29): builds run with GOTOOLCHAIN=local, so they never try to
// download a toolchain over the network — even when the ambient
// environment says GOTOOLCHAIN=auto.
func TestDefaultGoBuilderSetsGoToolchainLocal(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "toolchain-env")
	stub := filepath.Join(dir, "go-stub")
	script := "#!/bin/sh\nprintf '%s' \"$GOTOOLCHAIN\" > \"$STUB_OUT\"\n"
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STUB_OUT", out)
	t.Setenv("GOTOOLCHAIN", "auto")
	dest := filepath.Join(dir, "bin", "5gpn-go")
	if err := DefaultGoBuilder(context.Background(), stub, dir, "./cmd/5gpn-go", dest); err != nil {
		t.Fatalf("DefaultGoBuilder with stub go: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "local" {
		t.Fatalf("GOTOOLCHAIN = %q, want local", string(data))
	}
}
