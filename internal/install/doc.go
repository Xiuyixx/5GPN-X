// Package install ports install.sh (779 lines) — the installer and
// transactional upgrader — into Go, and assembles the runtime the
// installer deploys.
//
// # What install.sh did, and where it lives now
//
//	install.sh main_install (5 stages, run_install_step, no rollback
//	  of completed stages)         -> Installer.Install / Stage* here
//	install.sh main_upgrade (preflight + tar backup to
//	  /var/backups/5gpn + upgrade_code transaction with snapshot and
//	  rollback, upgrade_stage labels) -> Installer.Upgrade /
//	  UpgradeTransaction here
//	bootstrap_install (clone/checkout to /opt/5gpn-source, commit
//	  verification, .install-attempt / .upgrade-attempt markers,
//	  .installed-commit)            -> bootstrap.go here
//	install.sh install_stage_deploy (mosdns / sniproxy / wa-shim /
//	  quic-proxy / mihomo / iOS profile / tgbot) -> Installer stages
//	  call the Go replacements instead: the native Go DNS pipeline
//	  (internal/dns), the Gateway ingress (internal/ingress, route
//	  (ii)), the in-process QUIC server (internal/quic), the
//	  sing-box SOCKS5 bridge (internal/dataplane/process) and the Go
//	  Bot (internal/bot). mosdns, sniproxy, wa-shim and mihomo are
//	  NOT downloaded, run or configured by this package (plan §1.4:
//	  the Go rewrite deletes mihomo; REWRITE_PLAN §11 retires the
//	  whatsapp Shim). Their old version locks were removed with them (U6); the
//	  only live lock is the sing-box version (SingBoxVersion in
//	  env.go).
//	Installation entrypoint: cmd/5gpn-ctl (no arguments installs,
//	  --upgrade upgrades) drives this package directly. The old
//	  shell entrypoints (install.sh, go-install.sh, scripts/*) were
//	  removed at M14; there is no shell installer anymore.
//
// # Paths and names kept identical to install.sh
//
// Base /opt/5gpn, source /opt/5gpn-source, backup /var/backups/5gpn,
// log /var/log/5gpn-install.log, markers .installed-commit /
// .install-attempt / .upgrade-attempt, 5gpn-ctl at
// /opt/5gpn/bin/5gpn-ctl, the Go runtime at /opt/5gpn/bin/5gpn-go,
// quic-proxy at /opt/5gpn/bin/quic-proxy, sing-box at
// /opt/5gpn/bin/sing-box with bridge configs in
// /opt/5gpn/etc/sing-box/, and the systemd units 5gpn-go.service
// (the main gateway service) and 5gpn-singbox@.service (one template
// instance per exit).
//
// # systemd hardening vs. runtime writes
//
// Both units generated here use ProtectSystem=full, which mounts
// /etc read-only. That is safe only because every directory the
// service writes at runtime is listed in ReadWritePaths, aligned
// with the configurable paths the code actually uses:
//   - the gateway (5gpn-go.service) writes /opt/5gpn (config),
//     /etc/5gpn (exits/rules), /etc/mosdns (DNS sets/state),
//     /var/lib/5gpn (Bot offset) and /var/log/5gpn;
//   - a sing-box bridge writes its bridge config under
//     process.ConfigDir (default /opt/5gpn/etc/sing-box — note this
//     is under /opt, not /etc) and its logs under process.LogDir
//     (default /var/log/5gpn). The unit takes both directories as
//     parameters and lists them, so a caller that points ConfigDir
//     somewhere under /etc (or anywhere else) still gets a working
//     unit instead of a runtime EROFS.
//
// The installer also creates the state/log directories the gateway
// unit declares (/var/lib/5gpn, /var/log/5gpn) when it installs the
// units: a ReadWritePaths entry that does not exist fails the unit
// with status=226/NAMESPACE, and the unit alone cannot create it.
//
// # DNS upstream state lives in two places (like the shell)
//
// configure_dns_upstreams wrote the six upstream state files
// (.remote_dns, .local_dns, .overseas_dns, .overseas_private_dns,
// .overseas_public_dns, .sniproxy_dns) to CONF_DIR
// (/opt/5gpn/etc) and install_mosdns / set_custom_dns mirrored
// them to /etc/mosdns, where the rendered config and the upgrade
// dns-preflight read them. dns.ConfigureUpstreams only writes the
// CONF_DIR copy, so Installer.writeDNSState mirrors all six files
// into MosdnsDir; without the mirror the upgrade preflight would
// find no .remote_dns and refuse every upgrade.
//
// # Runtime assembly (M13 wiring, REWRITE_PLAN §11)
//
// Runtime assembles the pieces the installer deploys and runs them
// in one process: one shared hint.Store handed to the DNS pipeline's
// OnRewrite, the Gateway and the QUIC server; the sing-box bridge
// registered as manage.ExitEngine with a bridge-backed
// manage.ExitStore prober; one shared ingress.ACMEChallenges handed
// to the Gateway and to cert.Manager (RegisterChallenge). It starts
// the Gateway (:80/:443, exclusive — no whatsapp Shim) plus the QUIC
// server and the DNS server (DoT :853). The Bot and the WhatsApp
// paths are NOT started here; cmd/5gpn-go's `run` keeps owning them
// until the entrypoint is switched to this Runtime.
package install
