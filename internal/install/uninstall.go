package install

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/cert"
	"github.com/Xiuyixx/5GPN-X/internal/service"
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

	// Stop the controllers before the independent bridges so no new
	// instances can start while the runtime tree is being removed.
	units := []string{UnitTgBot, UnitGateway, UnitIOSSocket, service.UnitUpdateRulesTimer, service.UnitUpdateRulesService}
	units = append(units, retiredGatewayUnits...)
	for _, unit := range append(append([]string{}, units...), ins.bridgeUnits(false)...) {
		_ = ins.Services.Stop(ctx, unit)
		_ = ins.Services.Disable(ctx, unit, false)
	}
	// Repair the host firewall BEFORE removing /etc/5gpn, otherwise
	// a managed /etc/nftables.conf would keep a dangling include
	// and fail to load on reboot (leaving the host with no
	// firewall). Also clears auto-mode persistence and the managed
	// marker.
	_ = ins.Host.CleanupOnUninstall(ctx)

	// Never delete generic service files, third-party drop-ins, users,
	// package binaries or an unrelated standalone Mihomo installation.
	for _, unit := range append(units, service.UnitIOSService, UnitMihomoTemplate) {
		_ = os.Remove(filepath.Join(ins.Paths.SystemdDir, unit))
	}
	_ = ins.ServicesCtl().DaemonReload(ctx)
	_ = os.RemoveAll(ins.Paths.BaseDir)
	for _, name := range []string{".public_ip", ".cache_size", ".remote_dns", ".local_dns", ".overseas_dns", ".overseas_private_dns", ".overseas_public_dns"} {
		_ = os.Remove(filepath.Join(ins.Paths.MosdnsDir, name))
	}
	if entries, err := os.ReadDir(ins.Paths.WireGuardDir); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "pgw-") && strings.HasSuffix(e.Name(), ".conf") {
				_ = os.Remove(filepath.Join(ins.Paths.WireGuardDir, e.Name()))
			}
		}
	}
	_ = os.Remove(ins.Paths.RulesFile)
	_ = os.Remove(ins.Paths.RulesDefault)
	_ = os.Remove(ins.Paths.QUICDNSFile)
	_ = os.RemoveAll(ins.Paths.ExitsDir)
	hooksDir := ins.ServiceConfig.RenewalHooksDir
	if hooksDir == "" {
		hooksDir = cert.DefaultRenewalHooksDir
	}
	_ = os.Remove(filepath.Join(hooksDir, "deploy", cert.DeployHookName))
	_ = os.Remove(filepath.Join(hooksDir, "pre", cert.PreHookName))
	_ = os.Remove(filepath.Join(hooksDir, "post", cert.PostHookName))
	_ = os.RemoveAll(ins.Paths.StateDir)
	_ = os.Remove(ins.Host.Config.SysctlFile)
	if _, err := os.Stat("/etc/nftables.conf.pgw-backup"); err == nil {
		ins.log().Warn("Pre-install firewall backup kept at /etc/nftables.conf.pgw-backup (restore manually if wanted).")
	}
	ins.log().Warn("SSL certificates in /etc/letsencrypt/live/ are kept. Remove manually if needed.")
	if _, err := os.Stat("/swapfile"); err == nil {
		ins.log().Warn("Swapfile /swapfile is kept. To remove: swapoff /swapfile && rm -f /swapfile && sed -i '/^\\/swapfile /d' /etc/fstab")
	}
	ins.log().OK("Uninstall completed")
	return nil
}
