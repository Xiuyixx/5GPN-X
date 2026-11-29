package install

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// GoBuilder builds one Go binary from the module source tree: the
// shell installed 5gpn-go with `go build -ldflags="-s -w"`, and
// the Go installer builds 5gpn-go and 5gpn-ctl the same way.
// Tests inject a fake that writes a stub binary.
type GoBuilder func(ctx context.Context, goBinary, sourceDir, pkg, dest string) error

// DefaultGoBuilder runs `go build -ldflags=-s -w -o <tmp> <pkg>` in
// sourceDir, then renames the temp file into place atomically.
// Building straight to the live binary path truncated it in
// place: a killed build (or a disk-full one) left a corrupt
// half-built 5gpn-go at the path systemd would restart from. The
// temp file lives in the destination directory so the rename is
// on the same filesystem (no cross-device copy).
//
// GOTOOLCHAIN=local is forced so the build never tries to download a
// toolchain over the network: the installer guarantees a go >= 1.23
// toolchain first (ensureGoToolchain), and a build that still found
// an older one must fail fast with a clear "requires go >= 1.23"
// error instead of hanging on a weak network or failing obscurely
// offline. A GOTOOLCHAIN already present in the environment is
// overridden (the appended value wins).
func DefaultGoBuilder(ctx context.Context, goBinary, sourceDir, pkg, dest string) error {
	if goBinary == "" {
		goBinary = "go"
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".build-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpPath)
	cmd := exec.CommandContext(ctx, goBinary, "build", "-ldflags=-s -w", "-o", tmpPath, pkg)
	cmd.Dir = sourceDir
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build %s: %w: %s", pkg, err, strings.TrimSpace(string(out)))
	}
	if err := renameFile(tmpPath, dest); err != nil {
		return fmt.Errorf("install built %s: %w", pkg, err)
	}
	return nil
}

// GoBinaryPath returns the go binary to build with: the toolchain
// the installer installed at <toolchainDir>/bin/go when it exists,
// otherwise "go" from PATH.
func GoBinaryPath(toolchainDir string) string {
	candidate := filepath.Join(toolchainDir, "bin", "go")
	if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
		return candidate
	}
	return "go"
}

// InstallCtl installs the 5gpn-ctl binary at <binDir>/5gpn-ctl
// (0755, atomic). With CtlSource set it copies that prebuilt binary;
// otherwise it builds ./cmd/5gpn-ctl from the source tree with the
// installer's GoBuilder. 5gpn-ctl itself is another agent's module
// (M12 CLI); the installer only owns placing the binary, exactly as
// install_ctl_entrypoint owned placing the shell 5gpn-ctl.
func (ins *Installer) InstallCtl(ctx context.Context) error {
	dest := filepath.Join(ins.Paths.BinDir(), "5gpn-ctl")
	if ins.CtlSource != "" {
		return installFile(ins.CtlSource, dest, 0o755)
	}
	return ins.buildGoBinary(ctx, "./cmd/5gpn-ctl", dest)
}

// InstallGoRuntimeBinary builds ./cmd/5gpn-go into <binDir>/5gpn-go
// (0755, atomic), or copies GoBinary when a prebuilt binary is set.
func (ins *Installer) InstallGoRuntimeBinary(ctx context.Context) error {
	dest := filepath.Join(ins.Paths.BinDir(), "5gpn-go")
	if ins.GoBinary != "" {
		return installFile(ins.GoBinary, dest, 0o755)
	}
	return ins.buildGoBinary(ctx, "./cmd/5gpn-go", dest)
}

func (ins *Installer) buildGoBinary(ctx context.Context, pkg, dest string) error {
	build := ins.GoBuild
	if build == nil {
		build = DefaultGoBuilder
	}
	return build(ctx, GoBinaryPath(ins.Paths.GoToolchainDir), ins.Paths.SourceDir, pkg, dest)
}

// installFile copies src to dest atomically with perm, refusing a
// missing source instead of installing nothing.
func installFile(src, dest string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("read %s: %w", src, err)
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".install-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, dest)
}
