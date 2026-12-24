package main

import (
	"bufio"
	"context"
	"fmt"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/host"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/service"
)

// uninstallPaths locates everything the uninstaller removes.
// Production defaults come from defaultUninstallPaths (deps.go);
// tests substitute a temporary tree. SysRoot prefixes the handful
// of absolute system paths ("" in production).
type uninstallPaths struct {
	SysRoot         string
	BaseDir         string // /opt/5gpn
	ConfDir         string // /opt/5gpn/etc
	MosdnsDir       string // /etc/mosdns
	DNSDistDir      string // /etc/dnsdist
	ExitsDir        string // /var/lib/5gpn/exits
	LegacyExitsDir  string // /etc/5gpn/exits (pre-fix10 location)
	WireGuardDir    string // /etc/wireguard
	SystemdDir      string // /etc/systemd/system
	SniproxyConf    string
	UpdateScript    string // /usr/local/bin/update-mosdns-rules.sh
	ApplyExitScript string // /usr/local/bin/5gpn-apply-exit.sh
	BackupsDir      string // /var/backups/5gpn -- NEVER removed
	SysctlFile      string
	GoProfile       string // /etc/profile.d/go.sh
	RenewHook       string // certbot deploy hook
	PreHook         string // certbot pre hook (5gpn.sh)
	PostHook        string // certbot post hook (5gpn.sh)
	StateDir        string // /var/lib/5gpn (ACME webroot, Bot offset)
}

// uninstaller performs do_uninstall (lib/uninstall.sh) in Go.
type uninstaller struct {
	paths    uninstallPaths
	services *service.Manager
	host     *host.Manager
	manager  func() (*manage.Manager, error)
	stdin    interface{ Read([]byte) (int, error) }
	out      interface{ Write([]byte) (int, error) }
}

func (c *CLI) cmdUninstall(ctx context.Context) error {
	if err := c.requireRoot(); err != nil {
		return err
	}
	if c.Uninstall == nil {
		return fmt.Errorf("uninstall is not wired")
	}
	return c.Uninstall(ctx)
}

// defaultUninstall is the production uninstaller.
func defaultUninstall(ctx context.Context, c *CLI, svc *service.Manager) error {
	u := &uninstaller{
		paths:    defaultUninstallPaths(),
		services: svc,
		host:     host.New(host.Config{}),
		manager:  c.OpenManager,
		stdin:    c.stdin(),
		out:      c.out(),
	}
	return u.run(ctx)
}

// run mirrors do_uninstall step by step. Every destructive step is
// best-effort where the shell used `|| true`; a failure to confirm
// aborts before anything is removed. Preserved, exactly as the
// shell: /var/backups/5gpn (upgrade backups), Let's Encrypt
// certificates, the swapfile, and /etc/nftables.conf.pgw-backup.
func (u *uninstaller) run(ctx context.Context) error {
	fmt.Fprintln(u.out, "! This will remove the 5GPN-X gateway, Bot, rules and DNS state (certificates, upgrade backups and the swapfile are kept).")
	fmt.Fprint(u.out, "Are you sure? [y/N]: ")
	scanner := bufio.NewScanner(u.stdin)
	confirm := ""
	if scanner.Scan() {
		confirm = strings.TrimSpace(scanner.Text())
	}
	if confirm != "y" && confirm != "Y" {
		fmt.Fprintln(u.out, "  Uninstall cancelled")
		return nil
	}

	// Switch the active exit to local first (best effort).
	if u.manager != nil {
		if m, err := u.manager(); err == nil {
			_ = m.SetExit(ctx, "local")
		}
	}
	// Drop the fwmark rule and flush the exit routing table.
	_ = exec.CommandContext(ctx, "ip", "rule", "del", "fwmark", "0x1", "table", "100").Run()
	_ = exec.CommandContext(ctx, "ip", "route", "flush", "table", "100").Run()

	// Bring WireGuard exits down.
	if entries, err := os.ReadDir(u.paths.WireGuardDir); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "pgw-") && strings.HasSuffix(e.Name(), ".conf") {
				_ = exec.CommandContext(ctx, "wg-quick", "down", strings.TrimSuffix(e.Name(), ".conf")).Run()
			}
		}
	}
	// Stop per-exit bridge units (sing-box; mihomo units are the
	// legacy name and are stopped too for a mixed install).
	if entries, err := os.ReadDir(u.paths.ExitsDir); err == nil {
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".type") {
				continue
			}
			name := strings.TrimSuffix(e.Name(), ".type")
			if process.ValidateInstanceName(name) != nil {
				continue
			}
			unit := "5gpn-mihomo@" + process.InstanceID(name) + ".service"
			_ = u.stopUnit(ctx, unit)
			_ = u.disableUnit(ctx, unit)
			_ = u.stopUnit(ctx, "5gpn-singbox@"+name+".service")
		}
	}
	// Stop and disable the service set.
	for _, unit := range []string{
		"mosdns", "dnsdist", "sniproxy", "wa-shim", "quic-proxy",
		"china-dns-race-proxy", "5gpn-ios-profile.socket",
		"5gpn-ios-profile", "5gpn-exit", "5gpn-tgbot", "5gpn-go",
	} {
		_ = u.stopUnit(ctx, unit)
		_ = u.disableUnit(ctx, unit)
	}
	// Remove unit files (legacy + new set) and daemon-reload.
	for _, unit := range []string{
		"mosdns", "sniproxy", "wa-shim", "quic-proxy",
		"china-dns-race-proxy", "5gpn-ios-profile",
		"update-mosdns-rules", "5gpn-exit", "5gpn-tgbot", "5gpn-go",
	} {
		_ = os.Remove(filepath.Join(u.paths.SystemdDir, unit+".service"))
		_ = os.Remove(filepath.Join(u.paths.SystemdDir, unit+".timer"))
		_ = os.Remove(filepath.Join(u.paths.SystemdDir, unit+".socket"))
	}
	for _, unit := range []string{
		"5gpn-ios-profile@.service", "5gpn-mihomo@.service", "5gpn-singbox@.service",
	} {
		_ = os.Remove(filepath.Join(u.paths.SystemdDir, unit))
	}
	for _, d := range []string{
		"quic-proxy.service.d", "mosdns.service.d",
		"dnsdist.service.d", "china-dns-race-proxy.service.d",
	} {
		_ = os.RemoveAll(filepath.Join(u.paths.SystemdDir, d))
	}
	_ = exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()

	// Remove installed trees and files.
	_ = os.RemoveAll(u.paths.BaseDir)
	_ = os.Remove(u.paths.SniproxyConf)
	_ = os.RemoveAll(u.paths.MosdnsDir)
	_ = os.RemoveAll(u.paths.DNSDistDir)
	_ = os.Remove(u.paths.UpdateScript)
	_ = os.Remove(u.sysPath("/usr/local/bin/update-dnsdist-rules.sh"))
	_ = os.Remove(u.sysPath("/usr/local/bin/mosdns"))
	_ = os.Remove(u.sysPath("/usr/local/sbin/sniproxy"))
	_ = os.Remove(u.paths.ApplyExitScript)
	if matches, err := filepath.Glob(filepath.Join(u.paths.WireGuardDir, "pgw-*.conf")); err == nil {
		for _, m := range matches {
			_ = os.Remove(m)
		}
	}

	// Repair the host firewall BEFORE removing /etc/5gpn, otherwise
	// a managed /etc/nftables.conf would keep a dangling include.
	// Best effort: a firewall error must not abort the uninstall.
	if u.host != nil {
		if err := u.host.CleanupOnUninstall(ctx); err != nil {
			fmt.Fprintf(u.out, "! firewall cleanup failed (ignored): %v\n", err)
		}
	}
	// Remove the exit trees and their parent dirs: the live dir
	// (/var/lib/5gpn/exits, whose parent is also removed as
	// StateDir below) and the pre-fix10 legacy dir
	// (/etc/5gpn/exits, whose parent /etc/5gpn also holds
	// rules.conf). The guards matter:
	// filepath.Dir("") is ".", and RemoveAll(".") must never run
	// when a caller builds paths without the field.
	if u.paths.ExitsDir != "" {
		_ = os.RemoveAll(u.paths.ExitsDir)
		_ = os.RemoveAll(filepath.Dir(u.paths.ExitsDir))
	}
	if u.paths.LegacyExitsDir != "" {
		_ = os.RemoveAll(filepath.Dir(u.paths.LegacyExitsDir))
	}
	_ = os.Remove(u.paths.RenewHook)
	// P6/P7: the certbot pre/post hooks (5gpn.sh) and the runtime
	// state dir (/var/lib/5gpn: ACME webroot + Bot offset) were
	// never cleaned up by the uninstaller.
	_ = os.Remove(u.paths.PreHook)
	_ = os.Remove(u.paths.PostHook)
	_ = os.RemoveAll(u.paths.StateDir)
	_ = os.Remove(u.paths.SysctlFile)
	_ = os.Remove(u.paths.GoProfile)

	if _, err := os.Stat(u.sysPath("/etc/nftables.conf.pgw-backup")); err == nil {
		fmt.Fprintln(u.out, "! Pre-install firewall backup kept at /etc/nftables.conf.pgw-backup (restore manually if wanted).")
	}
	if u.paths.SysRoot == "" {
		_ = exec.CommandContext(ctx, "userdel", "pxout").Run()
		_ = exec.CommandContext(ctx, "userdel", "mosdns").Run()
	}
	fmt.Fprintln(u.out, "! SSL certificates in /etc/letsencrypt/live/ are kept. Remove manually if needed.")
	if _, err := os.Stat(u.sysPath("/swapfile")); err == nil {
		fmt.Fprintln(u.out, "! Swapfile /swapfile is kept. To remove: swapoff /swapfile && rm -f /swapfile && sed -i '/^\\/swapfile /d' /etc/fstab")
	}
	fmt.Fprintln(u.out, "✓ Uninstall completed")
	return nil
}

// sysPath prefixes an absolute system path with SysRoot (tests).
func (u *uninstaller) sysPath(p string) string {
	if u.paths.SysRoot == "" {
		return p
	}
	return filepath.Join(u.paths.SysRoot, p)
}

func (u *uninstaller) stopUnit(ctx context.Context, unit string) error {
	if u.services != nil {
		return u.services.Stop(ctx, unit)
	}
	return exec.CommandContext(ctx, "systemctl", "stop", unit).Run()
}

func (u *uninstaller) disableUnit(ctx context.Context, unit string) error {
	if u.services != nil {
		return u.services.Disable(ctx, unit, false)
	}
	return exec.CommandContext(ctx, "systemctl", "disable", unit).Run()
}
