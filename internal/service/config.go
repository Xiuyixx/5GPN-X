// Package service ports the service installation and orchestration part of
// lib/services.sh: locked binary installation (SHA256), systemd unit
// generation/installation/lifecycle, timers, and the show_status summary.
//
// Behaviour kept from the shell originals (names, ports, timer periods,
// environment variable names, unit text, show_status layout) is documented
// on each function. Services that the Go rewrite replaces are NOT installed
// here; see services.go for the old-to-new mapping table.
//
// Configuration for this package lives in this package (Config), not in
// internal/config: systemd paths, binary paths and timer periods are
// service-installation settings, and the shared runtime config in
// internal/config is intentionally untouched.
package service

import (
	"path/filepath"
	"time"
)

// Paths and constants kept identical to install.sh / lib/services.sh.
const (
	// DefaultBaseDir is BASE_DIR in install.sh.
	DefaultBaseDir = "/opt/5gpn"
	// DefaultConfDir is CONF_DIR ($BASE_DIR/etc).
	DefaultConfDir = "/opt/5gpn/etc"
	// DefaultBinDir is $BASE_DIR/bin.
	DefaultBinDir = "/opt/5gpn/bin"
	// DefaultWWWDir is WWW_DIR in install.sh (iOS profile static files).
	DefaultWWWDir = "/opt/5gpn/www"
	// DefaultSystemdDir is where units are installed.
	DefaultSystemdDir = "/etc/systemd/system"
	// DefaultGoBinary is the installed Go runtime binary.
	DefaultGoBinary = "/opt/5gpn/bin/5gpn-go"
	// DefaultGoConfig is PGW_GO_CONFIG's default (cmd/5gpn-go).
	DefaultGoConfig = "/opt/5gpn/etc/5gpn-go.json"
	// DefaultGoOffset is PGW_GO_OFFSET's default (Bot poll offset).
	DefaultGoOffset = "/var/lib/5gpn/tgbot-go.offset"
	// DefaultQUICDNSFile is the in-process QUIC server's -dns-file
	// argument (overseas DNS list, kept for config compat; the
	// server dials by domain and does not read it).
	DefaultQUICDNSFile = "/var/lib/5gpn-quic/remote-dns"
	// DefaultQUICListen is the in-process QUIC server's listen
	// address (UDP :443).
	DefaultQUICListen = "0.0.0.0:443"
	// DefaultUpdateRulesScript is the rules updater invoked by the weekly
	// timer. P7: the weekly job is `5gpn-ctl --update-rules` (no flags =
	// online update). The old /usr/local/bin/update-mosdns-rules.sh was
	// deleted with the shell stack in M14 and nothing recreates it, so
	// the timer must not point at it any more.
	DefaultUpdateRulesScript = "/opt/5gpn/bin/5gpn-ctl --update-rules"
	// DefaultRenewalHooksDir is certbot's renewal-hooks directory; the
	// deploy hook (M8) is installed there.
	DefaultRenewalHooksDir = "/etc/letsencrypt/renewal-hooks"
	// DefaultDomainFile is ${CONF_DIR}/.domain, read by show_status.
	DefaultDomainFile = "/opt/5gpn/etc/.domain"
	// DefaultCurrentExitFile is ${CONF_DIR}/current-exit, read by show_status.
	DefaultCurrentExitFile = "/opt/5gpn/etc/current-exit"
	// DefaultCacheSizeFile is /etc/mosdns/.cache_size, read by show_status
	// for the memory-profile line. The file is a mosdns leftover; the line
	// is only printed while the file exists.
	DefaultCacheSizeFile = "/etc/mosdns/.cache_size"
	// DefaultTgBotEnvFile is ${CONF_DIR}/tgbot.env (0600).
	DefaultTgBotEnvFile = "/opt/5gpn/etc/tgbot.env"
	// DefaultMgmtPath is MGMT in tgbot.env: $BASE_DIR/bin/5gpn-ctl.
	DefaultMgmtPath = "/opt/5gpn/bin/5gpn-ctl"

	// IOSProfilePort is IOS_PROFILE_PORT in install.sh (:8111).
	IOSProfilePort = 8111
	// QUICPort is the UDP QUIC proxy port (:443).
	QUICPort = 443
	// DoTPort is the DNS-over-TLS port (:853).
	DoTPort = 853
	// DefaultServiceUser is EXIT_USER (pxout) in install.sh, used by
	// the gateway unit.
	DefaultServiceUser = "pxout"
	// DefaultRootUser is the user for the Go runtime / Bot / iOS units.
	DefaultRootUser = "root"

	// GoToolchainVersion is GO_VER in install_deps (services.sh).
	// It must satisfy go.mod's `go 1.23` line: a locked toolchain
	// older than that would make `go build` try to download a newer
	// toolchain (GOTOOLCHAIN=auto), which fails offline. Keep in
	// sync with install.DefaultGoToolchainVersion (a test pins the
	// equality) and GoToolchainSHA256 in binary.go.
	GoToolchainVersion = "1.23.12"
)

// Config holds the service-installation settings for one Manager.
//
// All fields are paths/values with production defaults; empty fields fall
// back to the Default* constants via WithDefaults, so tests can point a
// Manager at a temporary directory tree without touching /etc or /opt.
type Config struct {
	// BaseDir is $BASE_DIR. Default /opt/5gpn.
	BaseDir string
	// BinDir is $BASE_DIR/bin. Default /opt/5gpn/bin.
	BinDir string
	// ConfDir is $BASE_DIR/etc. Default /opt/5gpn/etc.
	ConfDir string
	// WWWDir is the iOS profile static directory. Default /opt/5gpn/www.
	WWWDir string
	// SystemdDir holds installed units. Default /etc/systemd/system.
	SystemdDir string
	// GoBinary is the 5gpn-go binary (run / run-bot / run-ios-profile).
	// Default /opt/5gpn/bin/5gpn-go.
	GoBinary string
	// GoConfigPath is PGW_GO_CONFIG. Default /opt/5gpn/etc/5gpn-go.json.
	GoConfigPath string
	// GoOffsetPath is PGW_GO_OFFSET. Default /var/lib/5gpn/tgbot-go.offset.
	GoOffsetPath string
	// QUICDNSFile is the in-process QUIC server's -dns-file argument.
	// Default /var/lib/5gpn-quic/remote-dns.
	QUICDNSFile string
	// QUICListen is the in-process QUIC server's listen address.
	// Default 0.0.0.0:443.
	QUICListen string
	// QUICIdleTimeout is the in-process QUIC server's idle timeout.
	// Zero means quic.DefaultIdleTimeout (90s, applied by
	// quic.Config.WithDefaults).
	QUICIdleTimeout time.Duration
	// QUICMaxSessions is the in-process QUIC server's max sessions.
	// Zero means quic.DefaultMaxSessions (512).
	QUICMaxSessions int
	// QUICClientCIDRs is the in-process QUIC server's client CIDRs
	// (comma-joined). Nil means quic.DefaultClientCIDR
	// (172.22.0.0/16).
	QUICClientCIDRs []string
	// QUICGatewayIP is the in-process QUIC server's gateway IP.
	// Empty omits the guard registration for it.
	QUICGatewayIP string
	// UpdateRulesScript is the weekly timer's ExecStart.
	// Default /opt/5gpn/bin/5gpn-ctl --update-rules.
	UpdateRulesScript string
	// RenewalHooksDir is certbot's renewal-hooks directory.
	// Default /etc/letsencrypt/renewal-hooks.
	RenewalHooksDir string
	// DomainFile is read by status collection. Default /opt/5gpn/etc/.domain.
	DomainFile string
	// CurrentExitFile is read by status collection.
	// Default /opt/5gpn/etc/current-exit.
	CurrentExitFile string
	// CacheSizeFile is read by status collection for the memory-profile
	// line. Default /etc/mosdns/.cache_size.
	CacheSizeFile string
	// TgBotEnvFile is the Bot environment file (0600).
	// Default /opt/5gpn/etc/tgbot.env.
	TgBotEnvFile string
	// MgmtPath is the MGMT value written into tgbot.env.
	// Default /opt/5gpn/bin/5gpn-ctl.
	MgmtPath string
	// IOSProfilePort is the iOS profile socket port. Default 8111.
	IOSProfilePort int
	// ServiceUser is the user the retired quic-proxy unit ran as.
	// The unit is gone (P3); the field is kept so old config
	// files still parse. Default pxout.
	ServiceUser string
	// GoUser runs 5gpn-go / 5gpn-tgbot. Default root.
	GoUser string
}

// Defaults returns a Config with every field set to its production value.
func Defaults() Config { return Config{}.WithDefaults() }

// WithDefaults fills every empty field with its production default.
func (c Config) WithDefaults() Config {
	if c.BaseDir == "" {
		c.BaseDir = DefaultBaseDir
	}
	if c.BinDir == "" {
		c.BinDir = filepath.Join(c.BaseDir, "bin")
	}
	if c.ConfDir == "" {
		c.ConfDir = filepath.Join(c.BaseDir, "etc")
	}
	if c.WWWDir == "" {
		c.WWWDir = filepath.Join(c.BaseDir, "www")
	}
	if c.SystemdDir == "" {
		c.SystemdDir = DefaultSystemdDir
	}
	if c.GoBinary == "" {
		c.GoBinary = filepath.Join(c.BinDir, "5gpn-go")
	}
	if c.GoConfigPath == "" {
		c.GoConfigPath = filepath.Join(c.ConfDir, "5gpn-go.json")
	}
	if c.GoOffsetPath == "" {
		c.GoOffsetPath = DefaultGoOffset
	}
	if c.QUICDNSFile == "" {
		c.QUICDNSFile = DefaultQUICDNSFile
	}
	if c.QUICListen == "" {
		c.QUICListen = DefaultQUICListen
	}
	if c.UpdateRulesScript == "" {
		c.UpdateRulesScript = DefaultUpdateRulesScript
	}
	if c.RenewalHooksDir == "" {
		c.RenewalHooksDir = DefaultRenewalHooksDir
	}
	if c.DomainFile == "" {
		c.DomainFile = filepath.Join(c.ConfDir, ".domain")
	}
	if c.CurrentExitFile == "" {
		c.CurrentExitFile = filepath.Join(c.ConfDir, "current-exit")
	}
	if c.CacheSizeFile == "" {
		c.CacheSizeFile = DefaultCacheSizeFile
	}
	if c.TgBotEnvFile == "" {
		c.TgBotEnvFile = filepath.Join(c.ConfDir, "tgbot.env")
	}
	if c.MgmtPath == "" {
		c.MgmtPath = filepath.Join(c.BinDir, "5gpn-ctl")
	}
	if c.IOSProfilePort == 0 {
		c.IOSProfilePort = IOSProfilePort
	}
	if c.ServiceUser == "" {
		c.ServiceUser = DefaultServiceUser
	}
	if c.GoUser == "" {
		c.GoUser = DefaultRootUser
	}
	return c
}
