package install

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/cert"
)

// Uninstall ports lib/uninstall.sh do_uninstall: stop and disable
// every service, delete the runtime tree, the DNS state, the exits
// and the firewall state. Let's Encrypt certificates and the
// swapfile are KEPT (the shell warned about both). Every destructive
// step is best-effort (|| true in the shell) except the confirmation
// itself: a refused confirmation aborts before anything is touched.
func (ins *Installer) Uninstall(ctx context.Context) error {
	confirm := ins.Confirm
	if confirm == nil {
		confirm = func() (bool, error) { return false, nil }
	}
	ins.log().Warn("This will remove the 5GPN-X gateway, Bot, rules and DNS state (certificates, upgrade backups and the swapfile are kept).")
	ok, err := confirm()
	if err != nil {
		return err
	}
	if !ok {
		ins.log().Info("Uninstall cancelled")
		return nil
	}

	// set_exit local (best effort): the exit file is reset without
	// touching the data plane, which is stopped below.
	_ = writeFileAtomic(filepath.Join(ins.Paths.ConfDir(), "current-exit"), []byte("local\n"), 0o644)

	// ip rule / route cleanup for the fwmark table (best effort).
	_, _ = ins.runCmd(ctx, "ip", "rule", "del", "fwmark", "0x1", "table", "100")
	_, _ = ins.runCmd(ctx, "ip", "route", "flush", "table", "100")

	// wg-quick down for every WireGuard exit (best effort).
	if entries, err := os.ReadDir(ins.Paths.WireGuardDir); err == nil {
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, "pgw-") && strings.HasSuffix(name, ".conf") {
				_, _ = ins.runCmd(ctx, "wg-quick", "down", strings.TrimSuffix(name, ".conf"))
			}
		}
	}

	// Stop the per-exit bridge/mihomo units (best effort).
	if entries, err := os.ReadDir(ins.Paths.ExitsDir); err == nil {
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".type") {
				continue
			}
			exit := strings.TrimSuffix(name, ".type")
			_, _ = ins.runCmd(ctx, "systemctl", "stop", SingBoxUnitName(exit))
			_, _ = ins.runCmd(ctx, "systemctl", "stop", "5gpn-mihomo@"+exit+".service")
		}
	}

	// Stop and disable the service set (best effort, including the
	// legacy names the shell listed).
	units := []string{
		"mosdns", "dnsdist", "sniproxy", "wa-shim", "quic-proxy",
		"china-dns-race-proxy", "5gpn-ios-profile.socket",
		"5gpn-ios-profile", "5gpn-exit", "5gpn-tgbot", UnitGateway,
	}
	for _, unit := range units {
		_ = ins.Services.Stop(ctx, unit)
		_ = ins.Services.Disable(ctx, unit, false)
	}
	// Repair the host firewall BEFORE removing /etc/5gpn, otherwise
	// a managed /etc/nftables.conf would keep a dangling include
	// and fail to load on reboot (leaving the host with no
	// firewall). Also clears auto-mode persistence and the managed
	// marker.
	_ = ins.Host.CleanupOnUninstall(ctx)

	// Unit files and drop-ins.
	unitNames := []string{
		"mosdns", "sniproxy", "wa-shim", "quic-proxy",
		"china-dns-race-proxy", "5gpn-ios-profile",
		"update-mosdns-rules", "5gpn-exit", "5gpn-tgbot", "5gpn-go",
	}
	for _, name := range unitNames {
		for _, suffix := range []string{".service", ".socket", ".timer"} {
			_ = os.Remove(filepath.Join(ins.Paths.SystemdDir, name+suffix))
		}
	}
	_ = os.Remove(filepath.Join(ins.Paths.SystemdDir, "5gpn-ios-profile@.service"))
	_ = os.Remove(filepath.Join(ins.Paths.SystemdDir, "5gpn-mihomo@.service"))
	_ = os.Remove(filepath.Join(ins.Paths.SystemdDir, UnitSingBoxTemplate))
	for _, dir := range []string{
		"quic-proxy.service.d", "mosdns.service.d",
		"dnsdist.service.d", "china-dns-race-proxy.service.d",
	} {
		_ = os.RemoveAll(filepath.Join(ins.Paths.SystemdDir, dir))
	}
	_, _ = ins.runCmd(ctx, "systemctl", "daemon-reload")

	// Files and trees.
	_ = os.RemoveAll(ins.Paths.BaseDir)
	_ = os.Remove("/etc/sniproxy.conf")
	_ = os.RemoveAll(ins.Paths.MosdnsDir)
	_ = os.RemoveAll("/etc/dnsdist")
	_ = os.Remove("/usr/local/bin/update-mosdns-rules.sh")
	_ = os.Remove("/usr/local/bin/update-dnsdist-rules.sh")
	_ = os.Remove("/usr/local/bin/mosdns")
	_ = os.Remove("/usr/local/sbin/sniproxy")
	_ = os.Remove("/usr/local/bin/5gpn-apply-exit.sh")
	if entries, err := os.ReadDir(ins.Paths.WireGuardDir); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "pgw-") && strings.HasSuffix(e.Name(), ".conf") {
				_ = os.Remove(filepath.Join(ins.Paths.WireGuardDir, e.Name()))
			}
		}
	}
	_ = os.RemoveAll("/etc/5gpn")
	_ = os.Remove("/etc/letsencrypt/renewal-hooks/deploy/99-reload-mosdns.sh")
	// P6/P7: the certbot pre/post hooks (5gpn.sh, which stop the
	// gateway for the standalone issuance and restart it after)
	// and the runtime state dir (/var/lib/5gpn, including the ACME
	// webroot /var/lib/5gpn/acme and the Bot offset) were never
	// cleaned up. The deploy hook above was already removed; the
	// hooks live under the same RenewalHooksDir.
	hooksDir := ins.ServiceConfig.RenewalHooksDir
	if hooksDir == "" {
		hooksDir = cert.DefaultRenewalHooksDir
	}
	_ = os.Remove(filepath.Join(hooksDir, "pre", cert.PreHookName))
	_ = os.Remove(filepath.Join(hooksDir, "post", cert.PostHookName))
	_ = os.RemoveAll(ins.Paths.StateDir)
	_ = os.Remove(ins.Host.Config.SysctlFile)
	_ = os.Remove("/etc/profile.d/go.sh")
	if _, err := os.Stat("/etc/nftables.conf.pgw-backup"); err == nil {
		ins.log().Warn("Pre-install firewall backup kept at /etc/nftables.conf.pgw-backup (restore manually if wanted).")
	}
	_, _ = ins.runCmd(ctx, "userdel", "pxout")
	_, _ = ins.runCmd(ctx, "userdel", "mosdns")
	ins.log().Warn("SSL certificates in /etc/letsencrypt/live/ are kept. Remove manually if needed.")
	if _, err := os.Stat("/swapfile"); err == nil {
		ins.log().Warn("Swapfile /swapfile is kept. To remove: swapoff /swapfile && rm -f /swapfile && sed -i '/^\\/swapfile /d' /etc/fstab")
	}
	ins.log().OK("Uninstall completed")
	return nil
}
