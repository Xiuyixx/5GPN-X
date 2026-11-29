// Package config defines the durable state used by the Go runtime.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Config is the first migration-safe subset of the runtime configuration.
// Fields intentionally mirror 5gpn-next so later services can share the model.
type Config struct {
	Egress   []EgressConfig  `json:"egress"`
	Bot      BotConfig       `json:"bot,omitempty"`
	DNS      DNSConfig       `json:"dns,omitempty"`
	Gateway  GatewayConfig   `json:"gateway,omitempty"`
	QUIC     QUICConfig      `json:"quic,omitempty"`
	WhatsApp WhatsAppConfig  `json:"whatsapp,omitempty"`
	Rules    []string        `json:"rules"`
	RuleSets []RuleSetConfig `json:"rulesets,omitempty"`
	// Final is the engine's fallback target: "DIRECT" (local egress)
	// or a named exit. It is always derived from DefaultExit (see
	// FinalForDefaultExit) — it is NOT a mode switch: the single
	// policy engine always runs, and Final only catches traffic
	// that matched no rule, app override, or domestic fallback.
	Final string `json:"final"`
	// DefaultExit is the default exit (5gpn-next model): "local"
	// for direct egress from the server, or a named exit. Unmatched
	// foreign traffic leaves through it (via Final). The old
	// three-way mode (local / smart / named exit) is gone: there is
	// no mode field anymore, and a stored "smart" is migrated to
	// "local" by MigrateDefaultExit.
	DefaultExit string `json:"default_exit,omitempty"`
	// PreferIPv4 forces every egress to fail IPv6-literal targets
	// in 0ms (5gpn-next prefer_ipv4, D40/D50): nil means true
	// (upstream default). When false, SOCKS5 exits use their
	// probed IPv6 capability (ProbeSocks5IPv6) and DIRECT uses the
	// local probe instead.
	PreferIPv4  *bool             `json:"prefer_ipv4,omitempty"`
	Apps        map[string]string `json:"apps,omitempty"`
	AppsChanged map[string]int64  `json:"apps_changed,omitempty"`
	// Policy is the category -> target map migrated one-time from
	// /etc/5gpn/policy-map.conf (P7). The text file stays the live
	// editing surface for rules.Store / the Bot (rename/delete
	// guards read it); this field is the migrated snapshot the
	// engine falls back to when the file is gone, and the
	// migration-diff reference. Keys are categories, values are
	// exit names or DIRECT / REJECT (normalised, see
	// migrate.LoadLegacy).
	Policy map[string]string `json:"policy_map,omitempty"`
	// Monitor carries the health-monitor alert settings (P7): the
	// Bot process (run-bot) has no monitor of its own, so it
	// persists the threshold / cooldown / switch here; the
	// gateway applies them at startup and on every SIGHUP reload
	// (Manager.Reload), which closes the Bot -> gateway loop.
	Monitor MonitorConfig `json:"monitor,omitempty"`
}

// MonitorConfig is the persisted health-monitor alert policy.
// Zero values mean "unset": the monitor defaults apply
// (alert after 3 failed cycles, 30-minute cooldown, alerts on).
type MonitorConfig struct {
	// AlertAfter is how many consecutive failed probe cycles
	// trigger an alert. 0 = default (3).
	AlertAfter int `json:"alert_after,omitempty"`
	// CooldownMin is the minimum gap between alerts for the same
	// exit, in minutes. 0 = default (30).
	CooldownMin int `json:"cooldown_min,omitempty"`
	// AlertsDisabled turns monitor alerts off entirely.
	AlertsDisabled bool `json:"alerts_disabled,omitempty"`
}

// GatewayConfig is the TCP takeover ingress listen addresses
// (route (ii): the Gateway owns :80/:443 exclusively). Empty
// addresses mean the production defaults (:80/:443), applied by
// install.Runtime via ingress.DefaultGatewayConfig — never
// hard-coded in a caller.
type GatewayConfig struct {
	HTTPListen string `json:"http_listen,omitempty"`
	TLSListen  string `json:"tls_listen,omitempty"`
}

type QUICConfig struct {
	Enabled bool   `json:"enabled"`
	Binary  string `json:"binary,omitempty"`
	Listen  string `json:"listen,omitempty"`
	DNSFile string `json:"dns_file,omitempty"`
}
type WhatsAppConfig struct {
	Enabled     bool   `json:"enabled"`
	Binary      string `json:"binary,omitempty"`
	Listen      string `json:"listen,omitempty"`
	Upstream    string `json:"upstream,omitempty"`
	DNS         string `json:"dns,omitempty"`
	NativeRelay bool   `json:"native_relay,omitempty"`
}

type DNSConfig struct {
	DoTListen string   `json:"dot_listen,omitempty"`
	DNSListen string   `json:"dns_listen,omitempty"`
	Upstream  []string `json:"upstream,omitempty"`
	// RemoteUpstream / LocalUpstream keep the --set-dns split
	// (overseas / domestic); Upstream is the merged race list the
	// DoT pipeline reads (P4/F7: the write path and the read path
	// are the same file). When the split is empty, Upstream alone
	// is used.
	RemoteUpstream []string `json:"remote_upstream,omitempty"`
	LocalUpstream  []string `json:"local_upstream,omitempty"`
	GatewayIP      string   `json:"gateway_ip,omitempty"`
	// PublicGatewayIP is the gateway address DoT hands to public
	// (non-172.22) sources for synthesised answers: it must be an
	// address the phone can route to — the gateway's public IP
	// (5gpn-next: GatewayIP "must be an address reachable by the
	// client"). Empty means "follow GatewayIP" (the in-network
	// 172.22.0.1); deployment sets this to the gateway's public
	// IP (177.0.143.27 on the test server). 172.22 clients always
	// get GatewayIP, never this.
	PublicGatewayIP string `json:"public_gateway_ip,omitempty"`
	// PublicRatePerMin / PublicRateBurst bound the per-source-IP
	// token bucket for public (non-172.22) DoT queries (D24/H1):
	// 0 means the dns package defaults (60/minute, burst 30).
	// Wired through to dns.Config so the limit is durable in
	// 5gpn-go.json instead of a code constant.
	PublicRatePerMin int    `json:"public_rate_per_min,omitempty"`
	PublicRateBurst  int    `json:"public_rate_burst,omitempty"`
	CertFile         string `json:"cert_file,omitempty"`
	KeyFile          string `json:"key_file,omitempty"`
}

type BotConfig struct {
	Token  string  `json:"token"`
	Admins []int64 `json:"admins"`
}

type RuleSetConfig struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Path     string `json:"path,omitempty"`
	Behavior string `json:"behavior,omitempty"`
}

type EgressConfig struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Addr        string `json:"addr,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Proto       string `json:"proto,omitempty"`
	Server      string `json:"server,omitempty"`
	URI         string `json:"uri,omitempty"`
}

// Fresh-install defaults for the runtime config. A config created
// by a fresh install (manage.Open falls back to migrate.LoadLegacy,
// which starts from Default()) must already carry them, or the
// gateway restarts forever on first boot:
//
//   - DefaultDNSListen is the plain-DNS listen address the DNS
//     server requires (dns.Config.Validate rejects an empty one).
//   - QUIC is enabled with the production listen address and DNS
//     file, matching the README (in-process QUIC on UDP :443).
const (
	// DefaultDNSListen is the loopback plain-DNS listen address.
	DefaultDNSListen = "127.0.0.1:5353"
	// DefaultGatewayIP is the synthetic gateway IP (see
	// dns.DefaultGatewayIP): the in-network gateway address
	// 172.22.0.1, matching 5gpn-next.
	DefaultGatewayIP = "172.22.0.1"
	// DefaultQUICListen is the QUIC takeover listen address (UDP :443).
	DefaultQUICListen = "0.0.0.0:443"
	// DefaultQUICDNSFile is the in-process QUIC server's -dns-file
	// (the overseas DNS list, kept for config compat; the server
	// dials by domain and does not read it).
	DefaultQUICDNSFile = "/var/lib/5gpn-quic/remote-dns"
)

// LegacyGatewayIP is the synthetic gateway IP the 1.2.0 line
// wrote into 5gpn-go.json (the host's public IP). 1.3.0 (P3/P7)
// uses the in-network gateway address instead; a deployed config
// that still names the old value is migrated once, with a note
// (see manage.Open / MigrationNotes).
const LegacyGatewayIP = "177.0.143.27"

// MigrateGatewayIP rewrites a config whose DNS.GatewayIP is the
// legacy public-IP value to DefaultGatewayIP. It reports whether
// anything changed; a config with no gateway_ip set (fresh
// installs inherit Default() already) or any other value is left
// untouched — only the exact legacy value is ever rewritten, so a
// deliberate operator override is never clobbered.
func MigrateGatewayIP(cfg Config) (Config, bool) {
	if cfg.DNS.GatewayIP != LegacyGatewayIP {
		return cfg, false
	}
	cfg.DNS.GatewayIP = DefaultGatewayIP
	return cfg, true
}

// IPv4Preferred reports whether IPv4 is forced for all egresses
// (5gpn-next Config.IPv4Preferred, D50): unset means true.
func (c Config) IPv4Preferred() bool {
	if c.PreferIPv4 == nil {
		return true
	}
	return *c.PreferIPv4
}

// FinalForDefaultExit maps a default exit to the engine FINAL
// target: "local" (or "") means direct egress ("DIRECT"), any named
// exit maps to itself.
func FinalForDefaultExit(defaultExit string) string {
	switch defaultExit {
	case "", "local", "direct", "DIRECT":
		return "DIRECT"
	default:
		return defaultExit
	}
}

// DefaultExitForFinal maps an engine FINAL target back to a default
// exit name: "DIRECT" (or "") means "local". A legacy "smart" FINAL
// (the removed mode) also maps to "local".
func DefaultExitForFinal(final string) string {
	switch final {
	case "", "direct", "DIRECT", "smart":
		return "local"
	default:
		return final
	}
}

// MigrateDefaultExit fills in DefaultExit for a config written
// before it existed, and rewrites a legacy "smart" FINAL (the
// removed mode) to the DIRECT fallback. It reports whether anything
// changed. The live server case (Final "smart", only the local
// exit) migrates to DefaultExit "local", Final "DIRECT".
func MigrateDefaultExit(cfg Config) (Config, bool) {
	changed := false
	if cfg.DefaultExit == "" {
		cfg.DefaultExit = DefaultExitForFinal(cfg.Final)
		changed = true
	} else if cfg.DefaultExit == "smart" {
		cfg.DefaultExit = "local"
		changed = true
	}
	if cfg.Final == "smart" {
		cfg.Final = FinalForDefaultExit(cfg.DefaultExit)
		changed = true
	}
	// An empty Final is left alone (the engine treats it as
	// DIRECT, and callers that require a Final — e.g.
	// ReadExistingConfig — still detect it as missing).
	return cfg, changed
}

func Default() Config {
	return Config{
		Egress:      []EgressConfig{{Name: "DIRECT", Type: "direct"}},
		Final:       "direct",
		DefaultExit: "local",
		Apps:        map[string]string{},
		DNS:         DNSConfig{DNSListen: DefaultDNSListen, GatewayIP: DefaultGatewayIP},
		QUIC:        QUICConfig{Enabled: true, Listen: DefaultQUICListen, DNSFile: DefaultQUICDNSFile},
	}
}

func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	if cfg.Apps == nil {
		cfg.Apps = map[string]string{}
	}
	// In-memory migration only (the caller saves when it wants the
	// migrated bytes on disk): a pre-default_exit config must
	// behave as its Final implied, and a legacy "smart" FINAL must
	// never reach the engine as a mode.
	cfg, _ = MigrateDefaultExit(cfg)
	return cfg, nil
}

func (c Config) Save(path string) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
