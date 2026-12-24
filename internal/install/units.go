package install

import (
	"fmt"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"os"
	"path/filepath"
	"strings"
)

// Systemd unit names for the gateway and its per-exit bridges.
const (
	// UnitGateway is the main gateway runtime service.
	UnitGateway = "5gpn-go.service"
	// UnitMihomoTemplate is the per-exit mihomo bridge template.
	UnitMihomoTemplate = "5gpn-mihomo@.service"
	// UnitQUICProxy is the retired QUIC SNI proxy service (unit
	// text owned by internal/service; named here so the upgrade can
	// detect and retire a leftover unit, and so the upgrade
	// snapshot can back it up). It is never installed or enabled
	// anymore: the gateway's in-process QUIC server owns UDP :443.
	UnitQUICProxy = "quic-proxy.service"
	// UnitTgBot is the Telegram control Bot service.
	UnitTgBot = "5gpn-tgbot.service"
	// UnitIOSSocket is the iOS profile socket (:8111).
	UnitIOSSocket = "5gpn-ios-profile.socket"
)

// MihomoUnitName returns the unit for a validated bridge instance.
func MihomoUnitName(exit string) string {
	return "5gpn-mihomo@" + process.InstanceID(exit) + ".service"
}

// GatewayUnitConfig configures the main gateway service unit.
type GatewayUnitConfig struct {
	// Binary is the 5gpn-go binary. Default /opt/5gpn/bin/5gpn-go.
	Binary string
	// ConfigPath is PGW_GO_CONFIG. Default /opt/5gpn/etc/5gpn-go.json.
	ConfigPath string
	// OffsetPath is PGW_GO_OFFSET. Default
	// /var/lib/5gpn/tgbot-go.offset.
	OffsetPath string
	// User runs the service. Default root (the gateway binds :80,
	// :443 and :853 and manages exits).
	User string
	// ReadWritePaths lists every directory the gateway writes at
	// runtime. Nil means the production set (see
	// DefaultGatewayReadWritePaths). It must cover the config dir,
	// the exits/rules dirs, the DNS state dir, the Bot offset dir
	// and the log dir, or ProtectSystem=full below turns those
	// writes into EROFS.
	ReadWritePaths []string
}

// DefaultGatewayReadWritePaths is the production writable set for
// the gateway: the runtime config, the exit/rule state, the DNS
// sets/state, the Bot offset and the logs. /run and /tmp stay
// writable under ProtectSystem=full without listing.
var DefaultGatewayReadWritePaths = []string{
	"/opt/5gpn",
	"/etc/5gpn",
	"/etc/mosdns",
	"/var/lib/5gpn",
	"/var/log/5gpn",
}

// GatewayMemoryMax is the 5gpn-go.service MemoryMax (P7).
//
// Pressure basis (internal/ingress/pressure_test.go,
// BenchmarkGateway1024TCP, sandbox 2026-11-28): the heap delta is
// linear at ~97.5 KB per concurrent TCP relay (256 conns +25.0 MB,
// 512 conns +49.9 MB; P3's 800-conn run gave the same slope,
// 78 MB), so 1024 concurrent TCP relays cost ~100 MB heap and
// ~60 MB RSS; P3 measured 512 concurrent QUIC sessions at +33.5 MB
// heap (~20 MB RSS). Worst case (1024 TCP + 512 QUIC on top of the
// ~50 MB idle RSS measured on the server) is ~130 MB RSS / ~165 MB
// heap. 384M covers that with room for the kernel socket-buffer /
// slab charged to the unit's cgroup (5gpn-next saw ~123 MB slab at
// full load on its box), while staying well under the server's
// 948 MB: gateway 384M + mihomo 192M leaves ~370 MB for the OS.
// 512M (5gpn-next's mihomo value, for a different process on a
// different box) was not copied.
const GatewayMemoryMax = "384M"

// MihomoMemoryMax is the 5gpn-mihomo@.service MemoryMax (P7):
// the 5gpn-next mihomo value (192M), kept — a SOCKS5 bridge holds
// one relay per exit with the Go heap already capped by
// GOMEMLIMIT=128MiB below, so 192M bounds it with headroom.
const MihomoMemoryMax = "192M"

// GatewayUnit renders the 5gpn-go.service unit text. It is the M12
// successor to service.Unit (which scripts/install-go-runtime.sh
// still uses): same ExecStart (`<bin> run`), same environment, plus
// the hardening the shell units already had on the sibling services
// (NoNewPrivileges, ProtectSystem=full with explicit
// ReadWritePaths). ProtectSystem=full mounts /etc read-only, so the
// writable set above is load-bearing — never drop a path the
// runtime writes without adding it here first. ExecReload is the N6
// hot reload (`kill -HUP $MAINPID`): the gateway re-reads its rules
// and current exit without restarting, so `systemctl reload
// 5gpn-go.service` applies a ctl rule/exit change live.
func GatewayUnit(cfg GatewayUnitConfig) string {
	if cfg.Binary == "" {
		cfg.Binary = "/opt/5gpn/bin/5gpn-go"
	}
	if cfg.ConfigPath == "" {
		cfg.ConfigPath = "/opt/5gpn/etc/5gpn-go.json"
	}
	if cfg.OffsetPath == "" {
		cfg.OffsetPath = "/var/lib/5gpn/tgbot-go.offset"
	}
	if cfg.User == "" {
		cfg.User = "root"
	}
	paths := cfg.ReadWritePaths
	if len(paths) == 0 {
		paths = DefaultGatewayReadWritePaths
	}
	return fmt.Sprintf(`[Unit]
Description=5GPN-X Go gateway runtime
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
User=%s
ExecStart=%s run
Environment=PGW_GO_CONFIG=%s
Environment=PGW_GO_OFFSET=%s
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
LimitNOFILE=65535
MemoryMax=%s
ReadWritePaths=%s

[Install]
WantedBy=multi-user.target
`, cfg.User, cfg.Binary, cfg.ConfigPath, cfg.OffsetPath, GatewayMemoryMax, strings.Join(paths, " "))
}

// MihomoUnitConfig specifies the binary and read-only configuration tree.
type MihomoUnitConfig struct {
	Binary    string
	ConfigDir string
}

// MihomoUnit runs independently of the gateway. The gateway publishes
// root-only JSON-compatible YAML, so the unit needs read access but no
// capabilities. Only its private per-instance state needs to be writable.
func MihomoUnit(cfg MihomoUnitConfig) string {
	if cfg.Binary == "" {
		cfg.Binary = "/opt/5gpn/bin/mihomo"
	}
	if cfg.ConfigDir == "" {
		cfg.ConfigDir = "/opt/5gpn/etc/mihomo"
	}
	return fmt.Sprintf(`[Unit]
Description=5GPN-X Mihomo exit (%%i)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=10

[Service]
Type=simple
ExecStart=%s -d /var/lib/5gpn/mihomo/%%i -f %s
StateDirectory=5gpn/mihomo/%%i
StateDirectoryMode=0700
UMask=0077
Restart=on-failure
RestartSec=3s
LimitNOFILE=65535
Environment=GOGC=50
Environment=GOMEMLIMIT=128MiB
MemoryMax=%s
NoNewPrivileges=true
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectClock=true
ProtectHostname=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
LockPersonality=true
RestrictRealtime=true
RestrictSUIDSGID=true
SystemCallArchitectures=native
MemoryDenyWriteExecute=true

[Install]
WantedBy=multi-user.target
`, cfg.Binary, filepath.Join(cfg.ConfigDir, "%i.yaml"), MihomoMemoryMax)
}

// Older Bot updaters only swap Go binaries. Refuse an incomplete migration
// before opening DoT so their health gate can roll back the old pair.
func CheckMihomoLayout(binary, template string) error {
	info, err := os.Stat(binary)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return fmt.Errorf("Mihomo binary missing; migrate using the new 5gpn-ctl --upgrade")
	}
	data, err := os.ReadFile(template)
	if err != nil || !strings.Contains(string(data), "ExecStart="+binary+" -d /var/lib/5gpn/mihomo/%i -f "+process.DefaultConfigDir+"/%i.yaml") {
		return fmt.Errorf("Mihomo unit missing or incompatible; migrate using the new 5gpn-ctl --upgrade")
	}
	return nil
}
