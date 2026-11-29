package install

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/cert"
	"github.com/Xiuyixx/5GPN-X/internal/dns"
	"github.com/Xiuyixx/5GPN-X/internal/logx"
	"github.com/Xiuyixx/5GPN-X/internal/service"
)

// CheckUpgradePrereqs ports main_upgrade's preflight: refuse a
// partial or unrecognised installation rather than run a fresh
// wizard. The domain file must be non-empty and the Go runtime
// config must exist (U7: the old check required the retired mosdns
// config.yaml / .remote_dns, so a fresh Go install with no mosdns
// legacy tree was refused as "incomplete"). The mosdns state files
// are kept as a fallback for hosts upgraded from a pre-Go install.
func (ins *Installer) CheckUpgradePrereqs() error {
	if !fileNonEmpty(filepath.Join(ins.Paths.ConfDir(), ".domain")) {
		return fmt.Errorf("现有安装不完整；升级未修改配置。请检查安装日志并修复安装后重试。")
	}
	goOK := fileExists(ins.runtimeConfigPath())
	dnsOK := goOK ||
		fileExists(filepath.Join(ins.Paths.MosdnsDir, "config.yaml")) ||
		fileNonEmpty(filepath.Join(ins.Paths.MosdnsDir, ".remote_dns"))
	if !dnsOK {
		return fmt.Errorf("现有安装不完整；升级未修改配置。请检查安装日志并修复安装后重试。")
	}
	return nil
}

// UpgradeBackupRoots returns the paths main_upgrade archives into
// the upgrade backup (code and all managed config; the Bot env file
// is deliberately never read, and state outside these paths is
// unchanged).
func (ins *Installer) UpgradeBackupRoots() []string {
	return []string{
		filepath.Join(ins.Paths.BaseDir, "bin"),
		ins.Paths.ConfDir(),
		"/etc/5gpn",
		"/etc/wireguard",
		ins.Paths.MosdnsDir,
		"/etc/sniproxy.conf",
		"/etc/letsencrypt",
		"/var/lib/5gpn",
		ins.Paths.SystemdDir,
		"/usr/local/bin/update-mosdns-rules.sh",
		"/usr/local/bin/mosdns",
		ins.Host.Config.SysctlFile,
	}
}

// Upgrade runs main_upgrade: preflight, tar backup to
// /var/backups/5gpn/upgrade.*, the .upgrade-attempt marker, and the
// transactional UpgradeCode. On failure the attempt marker and the
// backup stay behind for diagnosis; on success the marker is
// removed.
func (ins *Installer) Upgrade(ctx context.Context) error {
	if err := ins.checkRoot(); err != nil {
		return err
	}
	// Serialize with any other in-flight install / upgrade /
	// self-update (see updateLock).
	release, err := ins.updateLock()
	if err != nil {
		return err
	}
	defer release()
	if err := ins.CheckUpgradePrereqs(); err != nil {
		return err
	}
	target, err := ins.resolveTargetCommit(ctx)
	if err != nil {
		return err
	}
	// Stage the target commit's source tree before any build:
	// without this, a stale checkout is rebuilt and the upgrade
	// reports success on the old version (1.2.3).
	if err := ins.prepareSource(ctx, target); err != nil {
		return fmt.Errorf("prepare source at %s: %w", target, err)
	}
	backupDir, err := func() (string, error) {
		if err := os.MkdirAll(ins.Paths.BackupDir, 0o700); err != nil {
			return "", fmt.Errorf("create upgrade backup dir: %w", err)
		}
		return os.MkdirTemp(ins.Paths.BackupDir, "upgrade.*")
	}()
	if err != nil {
		return err
	}
	if _, err := CreateBackup(backupDir, ins.UpgradeBackupRoots()); err != nil {
		// A failed backup leaves a half-written backup dir
		// behind; remove it so a later upgrade does not mistake
		// it for a usable restore point (and so the disk does
		// not fill with partial backups). No backup was made.
		_ = os.RemoveAll(backupDir)
		return fmt.Errorf("upgrade backup failed (no backup was made; the partial backup dir was removed): %w", err)
	}
	// The upgrade log lives inside the backup, as in main_upgrade.
	upgradeLog := filepath.Join(backupDir, "upgrade.log")
	if _, err := logx.InitInstallLogAt(upgradeLog, now()); err != nil {
		return err
	}
	ins.Paths.LogPath = upgradeLog
	if err := WriteAttempt(ins.Paths.BaseDir, ModeUpgrade, target); err != nil {
		return err
	}
	ins.log().Info(fmt.Sprintf("升级备份与日志: %s（含敏感配置，仅 root 可读）", backupDir))
	r := ins.runner()
	if err := r.RunStep("更新程序并检查已有服务", func(w io.Writer) error {
		return ins.UpgradeCode(ctx)
	}); err != nil {
		return fmt.Errorf("upgrade failed; manual restore: tar -xzf %s/config-code.tar.gz -C / (backup retained at %s): %w", backupDir, backupDir, err)
	}
	if err := WriteInstalledCommit(ins.Paths.BaseDir, target); err != nil {
		return err
	}
	if err := RemoveAttempt(ins.Paths.BaseDir, ModeUpgrade); err != nil {
		return err
	}
	ins.log().OK("升级完成；已迁移托管模板并重新生成配置，用户数据和原有服务状态已保留。")
	return nil
}

// UpgradeCode ports upgrade_code: the staged, transactional code
// deployment. Stages (upgrade_stage labels) run in order; any
// failure rolls the snapshot back, reloads the daemon and restarts
// the units that were active before the upgrade, and leaves the
// snapshot on disk when the rollback itself fails. A rollback
// failure is part of the returned error (with the snapshot path),
// never silently discarded.
func (ins *Installer) UpgradeCode(ctx context.Context) (err error) {
	snapshotPaths := UpgradeSnapshotPaths(ins.Paths, ins.Host.Config.SysctlFile)
	// U5: the new upgrade steps mutate paths the base list does
	// not cover — the THP unit and pgw-exit nft file (firewall +
	// tuning), the auto-allow unit, and the iOS per-connection
	// service unit. Snapshot them too so a failed upgrade rolls
	// them back; the legacy units are snapshotted inside
	// UpgradeSnapshotPaths. StageDependencies' own mutations
	// (system packages, the Go toolchain, /etc/profile.d/go.sh)
	// are host state outside the snapshot, exactly as a fresh
	// install never rolls back completed stages — they are not
	// restored on failure, only reported.
	snapshotPaths = append(snapshotPaths,
		ins.Host.Config.THPUnitFile,
		ins.Host.Config.ExitNFTFile,
		ins.Host.Config.AutoAllowUnit,
		filepath.Join(ins.Paths.SystemdDir, service.UnitIOSService),
	)
	txn, err := NewUpgradeTransaction(ins.Paths.BaseDir, snapshotPaths)
	if err != nil {
		return err
	}
	committed := false
	// quicProxyWasInstalled / quicProxyWasActive record the
	// leftover quic-proxy.service state before the retire stage,
	// so a failed upgrade can put it back (M6).
	var quicProxyWasInstalled, quicProxyWasActive bool
	defer func() {
		if committed {
			return
		}
		// Undo the conntrack sysctl migration and the snapshot
		// restore. Either failing is part of the returned error:
		// a silent rollback failure used to report only the
		// original stage error while the host was left
		// half-rolled-back.
		var rbErrs []error
		if rerr := ins.Host.RollbackPushConntrackTimeout(ctx); rerr != nil {
			rbErrs = append(rbErrs, fmt.Errorf("undo conntrack sysctl migration: %w", rerr))
		}
		if rerr := txn.Rollback(ctx, ins.daemonReload, func(ctx context.Context, unit string) error {
			return ins.Services.Restart(ctx, unit)
		}); rerr != nil {
			rbErrs = append(rbErrs, rerr)
		}
		// Undo the quic-proxy retire: the upgrade failed, so the
		// leftover unit goes back to its pre-upgrade state
		// (enabled, and running again when it was active).
		if quicProxyWasInstalled {
			if rerr := ins.restoreQUICProxy(ctx, quicProxyWasActive); rerr != nil {
				rbErrs = append(rbErrs, rerr)
			}
		}
		if len(rbErrs) > 0 {
			joined := errors.Join(rbErrs...)
			if err != nil {
				err = fmt.Errorf("%w; upgrade rollback failed (snapshot retained at %s): %v", err, txn.Dir(), joined)
			} else {
				err = fmt.Errorf("upgrade rollback failed (snapshot retained at %s): %v", txn.Dir(), joined)
			}
		}
	}()

	txn.SetStage("dns-preflight")
	remote, local, err := ins.upgradeDNSPreflight()
	if err != nil {
		return err
	}
	txn.SetActiveUnits(ins.activeUnits(ctx))

	txn.SetStage("sysctl-migration")
	if err := ins.Host.MigratePushConntrackTimeout(ctx); err != nil {
		return err
	}

	// U5: align the upgrade with the fresh-install steps. The
	// dependencies stage (system packages, Go toolchain, certbot
	// requirement) runs before the code deploy, as on a fresh
	// install — a host that cannot satisfy go.mod's toolchain
	// must fail here, before any binary is rebuilt.
	txn.SetStage("dependencies")
	if err := ins.StageDependencies(ctx, io.Discard); err != nil {
		return err
	}

	// The public IP is detected by StageDependencies; an existing
	// config that still lacks public_gateway_ip gets it now, so
	// the upgraded gateway stops synthesising the unreachable
	// 172.22.0.1 for public DoT sources.
	if err := ins.ensurePublicGatewayIP(); err != nil {
		return err
	}

	txn.SetStage("deploy-code")
	if err := writeQUICDNSFile(ins.Paths.QUICDNSFile, strings.Join(remote, " ")); err != nil {
		return err
	}
	// The upgrade rebuilds the Go binaries below, so the toolchain
	// must satisfy go.mod first (D29): a host installed with the old
	// 1.22.4 lock would otherwise hit a GOTOOLCHAIN download at
	// build time. ensureGoToolchain is a no-op when a go >= 1.23 is
	// already present, so offline upgrades keep working.
	if err := ins.ensureGoToolchain(ctx); err != nil {
		return err
	}
	if err := ins.InstallCtl(ctx); err != nil {
		return err
	}
	if err := ins.InstallGoRuntimeBinary(ctx); err != nil {
		return err
	}
	if err := ins.installUnits(ctx); err != nil {
		return err
	}

	// U5: the fresh-install steps the upgrade never ran, in
	// fresh-install order (firewall + tuning is step 6, services
	// step 7). RemoveLegacyUnits drops the replaced units (their
	// files are snapshotted, so a rollback restores them);
	// applyFirewallAndTuning re-applies tuning, the egress nft
	// table and the firewall mode, and refreshes the low-memory
	// drop-ins.
	txn.SetStage("legacy-units")
	if err := ins.Services.RemoveLegacyUnits(ctx); err != nil {
		return err
	}
	txn.SetStage("firewall-tuning")
	if err := ins.applyFirewallAndTuning(ctx); err != nil {
		return err
	}

	// B5: the weekly rules-update timer + service are installed by
	// SetupSchedules on the fresh-install path (StageFinalize) but
	// the upgrade path never called it, so an upgraded host kept
	// the M14-deleted /usr/local/bin/update-mosdns-rules.sh as the
	// service ExecStart and the Sunday 03:00 update failed with
	// 203/EXEC. SetupSchedules rewrites both units idempotently
	// with the same text a fresh install writes (OnCalendar Sun
	// 03:00, Persistent=true, ExecStart 5gpn-ctl --update-rules),
	// so running it here makes upgrade and install agree. It also
	// (re)installs the cert deploy hook, which the renew-hook
	// stage below installs again — same file, same content.
	txn.SetStage("schedules")
	if err := ins.Services.SetupSchedules(ctx); err != nil {
		return err
	}

	// U5: the remaining fresh-install service steps. InstallIOSProfile
	// re-installs the iOS socket + per-connection service (fresh
	// installs generate the mobileconfig too; the upgrade keeps
	// the existing profile file — only the units are refreshed).
	// RefreshTgBot refreshes only the Bot unit: the token is never
	// read back on upgrade, so an upgrade with no token configured
	// must not rewrite (or blank) tgbot.env.
	txn.SetStage("ios-profile")
	if err := ins.Services.InstallIOSProfile(ctx); err != nil {
		return err
	}
	txn.SetStage("tgbot-refresh")
	if err := ins.Services.RefreshTgBot(ctx); err != nil {
		return err
	}

	// P7: the offline-dns stage (mosdns config render) is gone
	// with RenderMosdnsConfig — no process reads config.yaml.
	txn.SetStage("renew-hook")
	if err := cert.InstallRenewHook(cert.Config{RenewalHooksDir: ins.ServiceConfig.RenewalHooksDir}); err != nil {
		return err
	}
	// A lineage issued the old standalone way still has
	// `authenticator = standalone` stored: repair it now (one
	// Gateway re-issuance) so the certbot.timer renewal takes
	// the Gateway path (N4). A missing renewal config or any
	// other authenticator means nothing to repair.
	if _, err := ins.Cert.RepairRenewalConfig(ctx); err != nil {
		return err
	}

	txn.SetStage("singbox-binary")
	if err := ins.installSingBox(ctx); err != nil {
		return err
	}

	// quic-proxy.service is retired (M12, REWRITE_PLAN.md §11):
	// the gateway's in-process QUIC server owns UDP :443. If a
	// leftover unit from an older install exists, disable + stop it
	// so it can no longer grab the port; it is never reinstalled or
	// re-enabled.
	txn.SetStage("retire-quic-proxy")
	installed, active, err := ins.retireQUICProxy(ctx)
	quicProxyWasInstalled, quicProxyWasActive = installed, active
	if err != nil {
		return err
	}

	for _, unit := range txn.activeUnits {
		txn.SetStage("restart-" + unit)
		if err := ins.Services.Restart(ctx, unit); err != nil {
			return fmt.Errorf("%s failed to start: %w", unit, err)
		}
		if !service.IsActive(ctx, ins.ServicesCtl(), unit) {
			return fmt.Errorf("%s failed to start", unit)
		}
	}

	// The restart loop only checked IsActive; verify the gateway
	// actually serves DoT before declaring the upgrade a success
	// (same check the self-update backend uses after a swap).
	if err := ins.waitGatewayHealthy(ctx); err != nil {
		return fmt.Errorf("gateway unhealthy after upgrade restart: %w", err)
	}

	_ = local // local upstreams were validated in preflight; the
	// rendered DNS config (offline-dns stage) consumes them from
	// the state files.
	committed = true
	return txn.Commit()
}

// upgradeDNSPreflight reads and normalises the stored remote/local
// upstreams (both must be non-empty), mirroring upgrade_code's
// dns-preflight stage.
func (ins *Installer) upgradeDNSPreflight() (remote, local []string, err error) {
	read := func(name string) (string, error) {
		data, err := os.ReadFile(filepath.Join(ins.Paths.MosdnsDir, name))
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(data)), nil
	}
	remoteRaw, err := read(".remote_dns")
	if err != nil {
		return nil, nil, fmt.Errorf("dns-preflight: read .remote_dns: %w", err)
	}
	localRaw, err := read(".local_dns")
	if err != nil {
		return nil, nil, fmt.Errorf("dns-preflight: read .local_dns: %w", err)
	}
	remote, err = dns.NormalizeUpstreamIPs(remoteRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("dns-preflight: %w", err)
	}
	local, err = dns.NormalizeUpstreamIPs(localRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("dns-preflight: %w", err)
	}
	if len(remote) == 0 || len(local) == 0 {
		return nil, nil, fmt.Errorf("dns-preflight: remote and local DNS upstreams must both be non-empty")
	}
	return remote, local, nil
}

// retireQUICProxy disables and stops a leftover quic-proxy.service
// from an older install, so the retired standalone proxy can no
// longer compete with the gateway's in-process QUIC server for UDP
// :443. It is a no-op when no such unit is installed or running.
// The unit file itself is left in place (uninstall removes it);
// only its enablement and runtime state are retired.
// retireQUICProxy disables and stops a leftover quic-proxy.service
// (retire M12). It returns whether the unit was installed and
// whether it was active before retiring, so a failed upgrade can
// put it back (restoreQUICProxy); the state is returned even when
// the retire itself fails, so the rollback path can still restore
// a half-retired unit.
func (ins *Installer) retireQUICProxy(ctx context.Context) (installed, active bool, err error) {
	ctl := ins.ServicesCtl()
	installed = ctl.UnitFileExists(ctx, UnitQUICProxy)
	active = service.IsActive(ctx, ctl, UnitQUICProxy)
	if !installed && !active {
		return false, false, nil
	}
	if err := ins.Services.Disable(ctx, UnitQUICProxy, false); err != nil {
		return installed, active, fmt.Errorf("disable quic-proxy.service: %w", err)
	}
	if err := ins.Services.Stop(ctx, UnitQUICProxy); err != nil {
		return installed, active, fmt.Errorf("stop quic-proxy.service: %w", err)
	}
	ins.log().Info("已退役旧 quic-proxy.service（disable + stop），UDP :443 改由网关进程内 QUIC 服务接管")
	return installed, active, nil
}

// restoreQUICProxy undoes retireQUICProxy after a failed upgrade:
// re-enable the unit, and restart it when it was active before
// retiring. Without this the upgrade failure leaves the
// (previously running) quic-proxy down and nothing on UDP :443.
func (ins *Installer) restoreQUICProxy(ctx context.Context, wasActive bool) error {
	if err := ins.Services.Enable(ctx, UnitQUICProxy, false); err != nil {
		return fmt.Errorf("re-enable quic-proxy.service: %w", err)
	}
	if !wasActive {
		return nil
	}
	if err := ins.Services.Restart(ctx, UnitQUICProxy); err != nil {
		return fmt.Errorf("restart quic-proxy.service: %w", err)
	}
	return nil
}

// activeUnits returns the units that are currently active, from the
// new service set plus any installed sing-box bridge instances, so
// only active units are restarted (enablement and stopped state are
// unchanged by an upgrade).
func (ins *Installer) activeUnits(ctx context.Context) []string {
	ctl := ins.ServicesCtl()
	// quic-proxy.service is retired (M12): it is never restarted
	// by an upgrade, even if it was active before — the retire
	// step disables + stops it instead.
	candidates := []string{UnitGateway, UnitTgBot}
	entries, err := os.ReadDir(ins.Paths.SystemdDir)
	if err == nil {
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, "5gpn-singbox@") && strings.HasSuffix(name, ".service") {
				candidates = append(candidates, name)
			}
		}
	}
	var active []string
	for _, unit := range candidates {
		if service.IsActive(ctx, ctl, unit) {
			active = append(active, unit)
		}
	}
	return active
}

// ServicesCtl exposes the systemctl backend the service manager
// uses, for IsActive checks. The Installer does not keep its own
// copy: the manager owns it.
func (ins *Installer) ServicesCtl() service.Systemctl {
	return ins.Services.Systemctl()
}

func (ins *Installer) daemonReload(ctx context.Context) error {
	_, err := ins.runCmd(ctx, "systemctl", "daemon-reload")
	return err
}
