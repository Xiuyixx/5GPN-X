package logx

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// System user/group names from common.sh and install.sh (EXIT_USER="pxout").
const (
	// ProxyUser is the egress user (sniproxy runs as it; the nft egress
	// mark matches its UID). install.sh: EXIT_USER="pxout".
	ProxyUser = "pxout"
	// MosdnsUser is the user mosdns runs as.
	MosdnsUser = "mosdns"
	// MosdnsHomeDir is the mosdns user's home directory.
	MosdnsHomeDir = "/etc/mosdns"
	// NologinShell is the shell for both system users (Debian path).
	NologinShell = "/usr/sbin/nologin"
	// FallbackNologinShell is the shell used by the fallback useradd
	// invocation in ensure_proxy_user (RHEL path).
	FallbackNologinShell = "/sbin/nologin"
)

// UserAdmin abstracts the system user database (id / useradd) so tests can
// substitute a fake and production code never creates users implicitly.
type UserAdmin interface {
	// Exists reports whether the user exists (the Shell `id -u <name>`).
	Exists(name string) bool
	// CreateSystemUser mirrors `useradd --system [--no-create-home |
	// --home-dir <homeDir>] --shell <shell> <name>`.
	CreateSystemUser(name, homeDir, shell string, noCreateHome bool) error
	// CreateSystemUserShort mirrors the fallback `useradd -r -s <shell> <name>`.
	CreateSystemUserShort(name, shell string) error
}

// OSUserAdmin is the production UserAdmin: real id/useradd commands.
type OSUserAdmin struct{}

// Exists implements UserAdmin.
func (OSUserAdmin) Exists(name string) bool {
	return exec.Command("id", "-u", name).Run() == nil
}

// CreateSystemUser implements UserAdmin.
func (OSUserAdmin) CreateSystemUser(name, homeDir, shell string, noCreateHome bool) error {
	args := []string{"--system"}
	if noCreateHome {
		args = append(args, "--no-create-home")
	} else if homeDir != "" {
		args = append(args, "--home-dir", homeDir)
	}
	args = append(args, "--shell", shell, name)
	return exec.Command("useradd", args...).Run()
}

// CreateSystemUserShort implements UserAdmin.
func (OSUserAdmin) CreateSystemUserShort(name, shell string) error {
	return exec.Command("useradd", "-r", "-s", shell, name).Run()
}

// EnsureProxyUserAs mirrors ensure_proxy_user for the given username: if the
// user exists, nothing happens; otherwise it tries the --system useradd and,
// only on failure, the -r fallback. A still-missing user only warns — the
// Shell version never fails here ("Could not create egress user ...") and
// returns 0.
func EnsureProxyUserAs(admin UserAdmin, username string, logger *Logger) {
	log := orDefault(logger)
	if admin.Exists(username) {
		return
	}
	if err := admin.CreateSystemUser(username, "", NologinShell, true); err != nil {
		_ = admin.CreateSystemUserShort(username, FallbackNologinShell)
	}
	if !admin.Exists(username) {
		log.Warnf("Could not create egress user %s", username)
	}
}

// EnsureProxyUser is EnsureProxyUserAs for the standard egress user pxout.
func EnsureProxyUser(admin UserAdmin, logger *Logger) {
	EnsureProxyUserAs(admin, ProxyUser, logger)
}

// EnsureMosdnsUser mirrors ensure_mosdns_user: it creates the mosdns system
// user (home /etc/mosdns, nologin shell) when missing. Unlike
// EnsureProxyUser, a creation failure is returned as an error — the Shell
// version runs under set -e and aborts there.
func EnsureMosdnsUser(admin UserAdmin, logger *Logger) error {
	if admin.Exists(MosdnsUser) {
		return nil
	}
	if err := admin.CreateSystemUser(MosdnsUser, MosdnsHomeDir, NologinShell, false); err != nil {
		return fmt.Errorf("create mosdns user: %w", err)
	}
	return nil
}

// CheckRoot mirrors check_root: it logs the Shell version's message and
// returns an error when the effective UID is not 0 (the Shell version exits
// 1 there).
func CheckRoot(logger *Logger) error {
	if os.Geteuid() != 0 {
		msg := "This script must be run as root (use sudo)"
		orDefault(logger).Error(msg)
		return errors.New(msg)
	}
	return nil
}
