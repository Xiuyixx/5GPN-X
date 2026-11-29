package service

import (
	"fmt"
)

// Unit names. systemd service names are part of the external interface and
// must not change (except the replaced services listed in services.go).
const (
	// UnitGoRuntime is the main Go runtime service (M12 wires `run`).
	UnitGoRuntime = "5gpn-go.service"
	// UnitQUICProxy is the retired QUIC SNI proxy service (P3
	// retired its binary too). The name is kept so the upgrade
	// path can disable/stop a leftover unit and the uninstall
	// path can remove it; it is never installed again.
	UnitQUICProxy = "quic-proxy.service"
	// UnitTgBot is the Telegram control Bot service.
	UnitTgBot = "5gpn-tgbot.service"
	// UnitIOSSocket is the iOS profile socket (:8111, Accept=yes).
	UnitIOSSocket = "5gpn-ios-profile.socket"
	// UnitIOSService is the per-connection iOS profile responder template.
	UnitIOSService = "5gpn-ios-profile@.service"
	// UnitUpdateRulesTimer is the weekly rules-update timer.
	UnitUpdateRulesTimer = "update-mosdns-rules.timer"
	// UnitUpdateRulesService is the oneshot service the timer triggers.
	UnitUpdateRulesService = "update-mosdns-rules.service"
	// UnitCertbotTimer is certbot's own renewal timer. It is owned by the
	// certbot package; this package only enables it (see SetupSchedules)
	// and installs the M8 deploy hook it calls.
	UnitCertbotTimer = "certbot.timer"
)

// IOSProfileCommand is the 5gpn-go subcommand the per-connection iOS
// profile unit runs. The HTTP service itself is internal/profile (M10);
// the cmd/5gpn-go wiring for this subcommand is M12's. The unit text below
// already points at the Go binary so the socket activation contract
// (StandardInput=socket, Environment=WWW_DIR=...) is fixed here.
const IOSProfileCommand = "run-ios-profile"

// TgBotUnit returns the 5gpn-tgbot.service unit text. The [Unit] and
// hardening lines are unchanged from setup_tgbot in services.sh; the only
// deliberate change is ExecStart: the Python tgbot.py is replaced by the Go
// Bot (M6) via `5gpn-go run-bot`, and PGW_GO_CONFIG points the Bot at the
// runtime config. EnvironmentFile (tgbot.env, TG_BOT_TOKEN/TG_ADMIN_IDS/
// MGMT) is kept verbatim.
func TgBotUnit(cfg Config) string {
	cfg = cfg.WithDefaults()
	return fmt.Sprintf(`[Unit]
Description=Proxy Gateway Telegram control bot
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
EnvironmentFile=%s
ExecStart=%s run-bot
Environment=PGW_GO_CONFIG=%s
Restart=on-failure
RestartSec=5
User=%s
UMask=0077
LimitCORE=0
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ReadWritePaths=/opt/5gpn /etc/5gpn /var/lib/5gpn /var/log/5gpn

[Install]
WantedBy=multi-user.target
`, cfg.TgBotEnvFile, cfg.GoBinary, cfg.GoConfigPath, cfg.GoUser)
}

// IOSProfileSocketUnit returns the 5gpn-ios-profile.socket unit text,
// unchanged from generate_ios_profile in services.sh: ListenStream
// 0.0.0.0:<port> (default 8111), Accept=yes, WantedBy=sockets.target.
func IOSProfileSocketUnit(cfg Config) string {
	cfg = cfg.WithDefaults()
	return fmt.Sprintf(`[Unit]
Description=Proxy Gateway iOS profile HTTP socket

[Socket]
ListenStream=0.0.0.0:%d
Accept=yes

[Install]
WantedBy=sockets.target
`, cfg.IOSProfilePort)
}

// IOSProfileServiceUnit returns the 5gpn-ios-profile@.service template
// text. The socket-activation contract is unchanged from
// generate_ios_profile (StandardInput=socket, StandardOutput=socket,
// StandardError=journal, Environment=WWW_DIR=<www dir>); the only
// deliberate change is ExecStart: ios-http.py is replaced by the Go
// profile server (M10) via `5gpn-go run-ios-profile`.
func IOSProfileServiceUnit(cfg Config) string {
	cfg = cfg.WithDefaults()
	return fmt.Sprintf(`[Unit]
Description=Proxy Gateway iOS profile responder (per-connection)

[Service]
Type=simple
ExecStart=%s %s
Environment=WWW_DIR=%s
StandardInput=socket
StandardOutput=socket
StandardError=journal
User=%s
`, cfg.GoBinary, IOSProfileCommand, cfg.WWWDir, cfg.GoUser)
}

// UpdateRulesTimerUnit returns the update-mosdns-rules.timer text,
// unchanged from setup_schedules in services.sh: every Sunday 03:00,
// Persistent=true, WantedBy=timers.target. The timer name and period are
// part of the external interface and stay as-is even though the updater
// behind it is now `5gpn-ctl --update-rules` (P7): the unit name keeps
// the mosdns-era name, the work is the Go ruleset updater.
func UpdateRulesTimerUnit() string {
	return `[Unit]
Description=Weekly gateway rules update

[Timer]
OnCalendar=Sun *-*-* 03:00:00
Persistent=true

[Install]
WantedBy=timers.target
`
}

// UpdateRulesServiceUnit returns the update-mosdns-rules.service text:
// Type=oneshot, ExecStart is the updater command (P7:
// `5gpn-ctl --update-rules`, no flags = online update; the old
// /usr/local/bin/update-mosdns-rules.sh was deleted with the shell
// stack in M14 and nothing recreates it).
func UpdateRulesServiceUnit(cfg Config) string {
	cfg = cfg.WithDefaults()
	return fmt.Sprintf(`[Unit]
Description=Update gateway rules (Loyalsoldier rule sets)

[Service]
Type=oneshot
ExecStart=%s
`, cfg.UpdateRulesScript)
}
