// Package migrate converts the current Bash/Python state into Go config.
//
// LoadLegacy is read-only with respect to the legacy tree: it only reads
// files under the legacy paths and never writes there. Persisting the
// result is the caller's job, via config.Save, which writes atomically
// (temporary file + fsync + rename).
//
// P7 retention note: this package was reviewed for retirement in the
// 1.3.0 P7 pass and deliberately KEPT. It is live: manage.Open falls
// back to it when 5gpn-go.json does not exist yet, and `5gpn-go
// migrate` calls it directly — and it is the only path that carries
// a 45ada77 (1.2.0) host's rules.conf / policy-map.conf / exits /
// mosdns state into the 1.3.0 JSON config. The mosdns rendered-config
// parser (parseMosDNSConfig) is one-time migration input, not a live
// dependency: no running process reads the rendered config any more.
// Delete this package only after the last pre-1.3.0 host has been
// migrated and its JSON config verified.
package migrate

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/apps"
	"github.com/Xiuyixx/5GPN-X/internal/config"
)

// Paths locates the legacy state. Only ConfDir, ExitsDir and Rules are
// required; the remaining fields default to the production layout when
// left empty, so existing callers keep working:
//
//	PolicyMap    -> <dir of Rules>/policy-map.conf
//	BotEnv       -> <ConfDir>/tgbot.env
//	MosDNSDir    -> /etc/mosdns
//	WireGuardDir -> /etc/wireguard
type Paths struct {
	ConfDir      string
	ExitsDir     string
	Rules        string
	PolicyMap    string
	BotEnv       string
	MosDNSDir    string
	WireGuardDir string
}

func (p Paths) resolved() Paths {
	if p.PolicyMap == "" && p.Rules != "" {
		p.PolicyMap = filepath.Join(filepath.Dir(p.Rules), "policy-map.conf")
	}
	if p.BotEnv == "" && p.ConfDir != "" {
		p.BotEnv = filepath.Join(p.ConfDir, "tgbot.env")
	}
	if p.MosDNSDir == "" {
		p.MosDNSDir = "/etc/mosdns"
	}
	if p.WireGuardDir == "" {
		p.WireGuardDir = "/etc/wireguard"
	}
	return p
}

// MigratedExtras holds everything LoadLegacy recovers from the legacy tree
// that has no field in config.Config yet. It is returned alongside the
// Config so callers can inspect, log or persist it separately; it is
// deliberately not merged into config.Config (see the per-field notes and
// the "suggested config fields" list in the module report).
//
// WARNING: WireGuard entries carry private keys. Never log or print a
// MigratedExtras value wholesale.
type MigratedExtras struct {
	// Policy maps a rules.conf category to its raw policy-map target
	// (exit name, "direct" or "block"), exactly as written in
	// policy-map.conf. PolicyNormalized is the same mapping with the
	// target folded the way mihomo-router-config.py target() does:
	// direct/direct-out/dir/local -> DIRECT, block/reject/reject-drop
	// -> REJECT, anything else unchanged.
	Policy           map[string]string `json:"policy,omitempty"`
	PolicyNormalized map[string]string `json:"policy_normalized,omitempty"`
	Bot              BotExtras         `json:"bot,omitempty"`
	DNS              DNSExtras         `json:"dns,omitempty"`
	// WireGuard holds one entry per parsed /etc/wireguard/pgw-*.conf.
	WireGuard []WireGuardExit `json:"wireguard,omitempty"`
	// Missing lists legacy source paths that did not exist. Their
	// absence is tolerated: the migration still succeeds and the
	// corresponding Config/Extras fields keep their defaults.
	Missing []string `json:"missing,omitempty"`
	// Warnings lists legacy content that was skipped or repaired
	// (malformed lines, invalid values, unknown policy targets,
	// unusable WireGuard configs). The migration still succeeds.
	Warnings []string `json:"warnings,omitempty"`
}

// BotExtras carries tgbot.env settings with no Config field. The token and
// admin list themselves live in Config.Bot.
type BotExtras struct {
	// MGMT is the management script path (tgbot.py default
	// /opt/5gpn/bin/5gpn-ctl).
	MGMT string `json:"mgmt,omitempty"`
	// StateFile is the bot poll-offset state path (tgbot.py default
	// /var/lib/5gpn/tgbot-state.json).
	StateFile string `json:"state_file,omitempty"`
	// InvalidAdminIDs are TG_ADMIN_IDS entries that are not numbers;
	// they are ignored, matching tgbot.py _parse_admin_ids.
	InvalidAdminIDs []string `json:"invalid_admin_ids,omitempty"`
}

// DNSExtras carries mosdns state with no Config field. The remote
// upstreams, gateway IP and certificate paths are additionally copied
// into Config.DNS (Upstream, GatewayIP, CertFile, KeyFile).
type DNSExtras struct {
	// Domain is the DoT domain from .domain.
	Domain string `json:"domain,omitempty"`
	// RemoteUpstreams are the overseas resolvers from .remote_dns
	// (normalised to host:port), also copied to Config.DNS.Upstream.
	RemoteUpstreams []string `json:"remote_upstreams,omitempty"`
	// LocalUpstreams are the domestic resolvers from .local_dns
	// (normalised to host:port).
	LocalUpstreams []string `json:"local_upstreams,omitempty"`
	// CacheSize is the effective mosdns cache size. It comes from
	// .cache_size, falling back to the size rendered in config.yaml,
	// and finally to the installer's default 500000 (update-rules.sh
	// uses the same fallback for a missing or non-numeric value).
	CacheSize int `json:"cache_size,omitempty"`
	// CacheSizeSet is true only when .cache_size existed and parsed
	// as a number; otherwise CacheSize is a fallback, not a fact.
	CacheSizeSet bool `json:"cache_size_set,omitempty"`
	// PublicIP is the server public IP from .public_ip (or the
	// black_hole address rendered in config.yaml), also copied to
	// Config.DNS.GatewayIP.
	PublicIP string `json:"public_ip,omitempty"`
	// CertDir is the mosdns certificate directory (<MosDNSDir>/certs).
	CertDir string `json:"cert_dir,omitempty"`
	// ConfigYAML is the rendered mosdns config path, when present.
	ConfigYAML string `json:"config_yaml,omitempty"`
}

// WireGuardExit is one parsed /etc/wireguard/pgw-*.conf, following
// mihomo-router-config.py wg_to_proxy: Interface Address / PrivateKey /
// MTU and Peer Endpoint / PublicKey / AllowedIPs / PresharedKey /
// PersistentKeepalive. PrivateKey and PresharedKey are secrets.
type WireGuardExit struct {
	Name                string   `json:"name"`
	Interface           string   `json:"interface,omitempty"`
	Endpoint            string   `json:"endpoint,omitempty"`
	Server              string   `json:"server,omitempty"`
	Port                int      `json:"port,omitempty"`
	Address             string   `json:"address,omitempty"`
	IPv6                string   `json:"ipv6,omitempty"`
	PrivateKey          string   `json:"-"`
	PresharedKey        string   `json:"-"`
	PublicKey           string   `json:"public_key,omitempty"`
	AllowedIPs          []string `json:"allowed_ips,omitempty"`
	MTU                 int      `json:"mtu,omitempty"`
	PersistentKeepalive int      `json:"persistent_keepalive,omitempty"`
	SourcePath          string   `json:"source_path,omitempty"`
}

func (e *MigratedExtras) missing(path string) {
	e.Missing = append(e.Missing, path)
}

func (e *MigratedExtras) warn(format string, args ...any) {
	e.Warnings = append(e.Warnings, fmt.Sprintf(format, args...))
}

// LoadLegacy reads the legacy tree at p and returns the Go config plus the
// extras that do not fit in config.Config. Missing legacy files are
// tolerated: they are recorded in extras.Missing and the corresponding
// fields keep their defaults, so a partial migration still succeeds.
// Malformed content in the new parsers (policy-map, tgbot.env, mosdns,
// WireGuard) is recorded in extras.Warnings and skipped; a malformed
// rules.conf line still fails, preserving the previous behaviour.
func LoadLegacy(p Paths) (config.Config, MigratedExtras, error) {
	p = p.resolved()
	cfg := config.Default()
	cfg.Egress = nil
	extras := MigratedExtras{
		Policy:           map[string]string{},
		PolicyNormalized: map[string]string{},
		Bot: BotExtras{
			MGMT:      "/opt/5gpn/bin/5gpn-ctl",
			StateFile: "/var/lib/5gpn/tgbot-state.json",
		},
		DNS: DNSExtras{CacheSize: 500000, CertDir: filepath.Join(p.MosDNSDir, "certs")},
	}
	if err := loadExits(&cfg, p.ExitsDir, &extras); err != nil {
		return config.Config{}, extras, err
	}
	if err := loadCurrent(&cfg, filepath.Join(p.ConfDir, "current-exit"), &extras); err != nil {
		return config.Config{}, extras, err
	}
	if err := loadRules(&cfg, p.Rules, &extras); err != nil {
		return config.Config{}, extras, err
	}
	if err := loadPolicyMap(p.PolicyMap, &extras); err != nil {
		return config.Config{}, extras, err
	}
	// P7: the policy map is migrated into the JSON config as well
	// (Config.Policy), so the migrated snapshot survives even if
	// the text file is later removed. The text file itself stays
	// the live editing surface (rules.Store / Bot guards read it);
	// this field is the snapshot + the fallback the engine uses
	// when the file is gone.
	if len(extras.PolicyNormalized) > 0 {
		cfg.Policy = map[string]string{}
		for k, v := range extras.PolicyNormalized {
			cfg.Policy[k] = v
		}
	}
	// fix13: bake the policy map's meaning into the migrated
	// rules. A rules.conf line "DOMAIN-SUFFIX,ai.example,AI"
	// only means anything via policy-map.conf "AI=direct", and
	// the policy map is gone from the engine — without this step
	// the rule silently dies in the new engine (the line path
	// skips unresolvable actions and the domain falls through to
	// FINAL), so the migration would change behaviour without
	// saying so. An action naming a real exit is left alone
	// (exit names win over categories); direct / block / proxy
	// spellings are already canonical.
	translateRuleCategories(&cfg, &extras)
	if err := loadBotEnv(&cfg, p.BotEnv, &extras); err != nil {
		return config.Config{}, extras, err
	}
	if err := loadMosDNS(&cfg, p.MosDNSDir, &extras); err != nil {
		return config.Config{}, extras, err
	}
	if err := loadWireGuard(&cfg, p.WireGuardDir, &extras); err != nil {
		return config.Config{}, extras, err
	}
	// Policy targets are only checkable once every exit source
	// (exits dir + WireGuard dir) has been read.
	validatePolicyTargets(&cfg, &extras)
	return cfg, extras, nil
}

func loadExits(cfg *config.Config, dir string, extras *MigratedExtras) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			extras.missing(dir)
			cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "DIRECT", Type: "direct"})
			return nil
		}
		return err
	}
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "DIRECT", Type: "direct"})
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".type") {
			continue
		}
		name := strings.TrimSuffix(entry.Name(), ".type")
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return err
		}
		typ := strings.TrimSpace(string(data))
		if name == "local" || name == "smart" || name == "" {
			continue
		}
		cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: name, Type: typ})
	}
	return nil
}

func loadCurrent(cfg *config.Config, path string, extras *MigratedExtras) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			extras.missing(path)
			cfg.Final = "DIRECT"
			cfg.DefaultExit = "local"
			return nil
		}
		return err
	}
	name := strings.TrimSpace(string(data))
	switch {
	case name == "" || name == "local" || name == "smart":
		// "smart" is the removed mode: it implied the single
		// engine with a local default, which is now just local.
		cfg.Final = "DIRECT"
		cfg.DefaultExit = "local"
	default:
		cfg.Final = name
		cfg.DefaultExit = name
	}
	return nil
}

func loadRules(cfg *config.Config, path string, extras *MigratedExtras) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			extras.missing(path)
			return nil
		}
		return err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	var pending string
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if strings.HasPrefix(line, "# 5GPN-APP ") {
			pending = strings.TrimSpace(strings.TrimPrefix(line, "# 5GPN-APP "))
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 3 {
			// A real rules.conf always ends with "FINAL,<target>"
			// (rules.sh appends it, rules-import.py emits it): two
			// fields, not three. Keep it verbatim like any other line.
			if len(parts) == 2 && strings.EqualFold(parts[0], "FINAL") {
				pending = ""
				cfg.Rules = append(cfg.Rules, line)
				continue
			}
			return fmt.Errorf("invalid legacy rule %q", line)
		}
		if pending != "" {
			if _, ok := apps.Get(pending); ok {
				cfg.Apps[pending] = normalizeTarget(parts[2])
			}
			pending = ""
		}
		cfg.Rules = append(cfg.Rules, line)
	}
	return s.Err()
}

// loadPolicyMap reads /etc/5gpn/policy-map.conf: one "<category>=<target>"
// per line, like mihomo-router-config.py load_policy_map (blank lines and
// "#" comments skipped, last duplicate wins). Lines without "=" are
// skipped with a warning instead of failing the migration.
func loadPolicyMap(path string, extras *MigratedExtras) error {
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			extras.missing(path)
			return nil
		}
		return err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !ok || key == "" || value == "" {
			extras.warn("policy-map: ignoring malformed line %q", line)
			continue
		}
		extras.Policy[key] = value
		extras.PolicyNormalized[key] = normalizePolicyTarget(value)
	}
	return s.Err()
}

// normalizePolicyTarget folds a policy-map target the way
// mihomo-router-config.py target() does.
func normalizePolicyTarget(target string) string {
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "direct", "direct-out", "dir", "local":
		return "DIRECT"
	case "block", "reject", "reject-drop":
		return "REJECT"
	default:
		return strings.TrimSpace(target)
	}
}

// translateRuleCategories resolves legacy category actions in the
// migrated rules through the policy map (see LoadLegacy): a bare
// action naming a policy-map category is replaced by the map's
// target in canonical form (DIRECT -> "direct", REJECT ->
// "block", an exit name -> "proxy:<name>"). Unknown names are
// left for the engine to fail closed on.
func translateRuleCategories(cfg *config.Config, extras *MigratedExtras) {
	if len(extras.PolicyNormalized) == 0 || len(cfg.Rules) == 0 {
		return
	}
	known := map[string]bool{}
	for _, e := range cfg.Egress {
		known[strings.ToLower(e.Name)] = true
	}
	byLower := map[string]string{}
	for k, v := range extras.PolicyNormalized {
		byLower[strings.ToLower(k)] = v
	}
	for i, line := range cfg.Rules {
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}
		act := strings.TrimSpace(parts[len(parts)-1])
		low := strings.ToLower(act)
		switch low {
		case "direct", "local", "dir", "direct-out", "block", "reject", "reject-drop", "proxy", "":
			continue
		}
		if strings.HasPrefix(low, "proxy:") {
			continue
		}
		if known[low] {
			continue // a real exit name, not a category
		}
		target, ok := byLower[low]
		if !ok {
			continue
		}
		var canon string
		switch strings.ToUpper(strings.TrimSpace(target)) {
		case "DIRECT":
			canon = "direct"
		case "REJECT":
			canon = "block"
		default:
			canon = "proxy:" + strings.TrimSpace(target)
		}
		parts[len(parts)-1] = canon
		cfg.Rules[i] = strings.Join(parts, ",")
	}
}

func validatePolicyTargets(cfg *config.Config, extras *MigratedExtras) {
	known := map[string]bool{"DIRECT": true, "REJECT": true, "": true}
	for _, e := range cfg.Egress {
		known[e.Name] = true
	}
	cats := make([]string, 0, len(extras.PolicyNormalized))
	for cat := range extras.PolicyNormalized {
		cats = append(cats, cat)
	}
	sort.Strings(cats)
	for _, cat := range cats {
		target := extras.PolicyNormalized[cat]
		if !known[target] {
			extras.warn("policy-map: category %q targets unknown exit %q", cat, target)
		}
	}
}

// loadBotEnv parses tgbot.env without sourcing it, like services.sh
// read_tgbot_setting: literal KEY=VALUE lines, trailing CR stripped,
// surrounding single or double quotes stripped, last assignment wins.
// TG_BOT_TOKEN and TG_ADMIN_IDS go to Config.Bot; MGMT and TG_STATE_FILE
// (which have no Config field) go to extras, keeping their tgbot.py
// defaults when absent.
func loadBotEnv(cfg *config.Config, path string, extras *MigratedExtras) error {
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			extras.missing(path)
			return nil
		}
		return err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimRight(s.Text(), "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "export "))
		key, value, ok := strings.Cut(trimmed, "=")
		if !ok {
			extras.warn("tgbot.env: ignoring malformed line %q", line)
			continue
		}
		key = strings.TrimSpace(key)
		value = unquoteEnv(strings.TrimSpace(value))
		switch key {
		case "TG_BOT_TOKEN":
			cfg.Bot.Token = value
		case "TG_ADMIN_IDS":
			admins, invalid := parseAdminIDs(value)
			cfg.Bot.Admins = admins
			for _, bad := range invalid {
				extras.Bot.InvalidAdminIDs = append(extras.Bot.InvalidAdminIDs, bad)
				extras.warn("tgbot.env: ignoring invalid TG_ADMIN_IDS entry %q", bad)
			}
		case "MGMT":
			if value != "" {
				extras.Bot.MGMT = value
			}
		case "TG_STATE_FILE":
			if value != "" {
				extras.Bot.StateFile = value
			}
		}
	}
	return s.Err()
}

func unquoteEnv(value string) string {
	if len(value) >= 2 {
		if (value[0] == '"' && value[len(value)-1] == '"') ||
			(value[0] == '\'' && value[len(value)-1] == '\'') {
			return value[1 : len(value)-1]
		}
	}
	return value
}

// parseAdminIDs splits TG_ADMIN_IDS on commas and whitespace, like
// tgbot.py _parse_admin_ids. Invalid entries are returned separately.
func parseAdminIDs(raw string) ([]int64, []string) {
	var admins []int64
	var invalid []string
	for _, item := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	}) {
		id, err := strconv.ParseInt(item, 10, 64)
		if err != nil {
			invalid = append(invalid, item)
			continue
		}
		admins = append(admins, id)
	}
	return admins, invalid
}

// loadMosDNS reads the mosdns state files under dir:
// .domain, .remote_dns, .local_dns, .public_ip, .cache_size, config.yaml
// and certs/fullchain.pem + certs/privkey.pem. The .remote_dns /
// .local_dns / .public_ip / .cache_size files are the source of truth
// (they are what update-rules.sh renders config.yaml from); config.yaml
// is only a fallback for values whose small file is missing.
func loadMosDNS(cfg *config.Config, dir string, extras *MigratedExtras) error {
	if _, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			for _, name := range []string{".domain", ".remote_dns", ".local_dns", ".public_ip", ".cache_size", "config.yaml"} {
				extras.missing(filepath.Join(dir, name))
			}
			return nil
		}
		return err
	}
	readTrimmed := func(name string) (string, bool) {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			if os.IsNotExist(err) {
				extras.missing(filepath.Join(dir, name))
			} else {
				extras.warn("mosdns: cannot read %s: %v", name, err)
			}
			return "", false
		}
		return strings.TrimSpace(string(data)), true
	}

	if domain, ok := readTrimmed(".domain"); ok && domain != "" {
		extras.DNS.Domain = domain
	}
	remoteFromFile := false
	if raw, ok := readTrimmed(".remote_dns"); ok {
		extras.DNS.RemoteUpstreams = normalizeUpstreams(splitDNSList(raw), extras, "mosdns .remote_dns")
		remoteFromFile = true
	}
	localFromFile := false
	if raw, ok := readTrimmed(".local_dns"); ok {
		extras.DNS.LocalUpstreams = normalizeUpstreams(splitDNSList(raw), extras, "mosdns .local_dns")
		localFromFile = true
	}
	if raw, ok := readTrimmed(".public_ip"); ok && raw != "" {
		if net.ParseIP(raw) == nil {
			extras.warn("mosdns: ignoring invalid public IP %q", raw)
		} else {
			extras.DNS.PublicIP = raw
		}
	}
	if raw, ok := readTrimmed(".cache_size"); ok {
		if size, err := strconv.Atoi(strings.TrimSpace(raw)); err != nil || size < 0 {
			extras.warn("mosdns: invalid cache size %q, using default 500000", raw)
		} else {
			extras.DNS.CacheSize = size
			extras.DNS.CacheSizeSet = true
		}
	}

	// Rendered config.yaml: fallback source for anything the small
	// files did not provide, plus the DoT listen address and the
	// certificate paths (template hardcodes
	// /etc/mosdns/certs/fullchain.pem + privkey.pem under dot_853).
	configPath := filepath.Join(dir, "config.yaml")
	if rendered, err := parseMosDNSConfig(configPath); err == nil {
		extras.DNS.ConfigYAML = configPath
		if !remoteFromFile {
			extras.DNS.RemoteUpstreams = appendDedup(extras.DNS.RemoteUpstreams, rendered.remote)
		}
		if !localFromFile {
			extras.DNS.LocalUpstreams = appendDedup(extras.DNS.LocalUpstreams, rendered.local)
		}
		if !extras.DNS.CacheSizeSet && rendered.cacheSize > 0 {
			extras.DNS.CacheSize = rendered.cacheSize
		}
		if extras.DNS.PublicIP == "" && rendered.serverIP != "" {
			extras.DNS.PublicIP = rendered.serverIP
		}
		if rendered.certFile != "" {
			cfg.DNS.CertFile = rendered.certFile
		}
		if rendered.keyFile != "" {
			cfg.DNS.KeyFile = rendered.keyFile
		}
		if rendered.dotListen != "" {
			cfg.DNS.DoTListen = rendered.dotListen
		}
	} else if !os.IsNotExist(err) {
		extras.warn("mosdns: cannot parse config.yaml: %v", err)
	} else {
		extras.missing(configPath)
	}

	// Certificate files: prefer the config.yaml paths; otherwise use
	// the conventional certs/ files when they exist on disk.
	certFile := filepath.Join(dir, "certs", "fullchain.pem")
	keyFile := filepath.Join(dir, "certs", "privkey.pem")
	if cfg.DNS.CertFile == "" {
		if _, err := os.Stat(certFile); err == nil {
			cfg.DNS.CertFile = certFile
		} else {
			extras.missing(certFile)
		}
	}
	if cfg.DNS.KeyFile == "" {
		if _, err := os.Stat(keyFile); err == nil {
			cfg.DNS.KeyFile = keyFile
		} else {
			extras.missing(keyFile)
		}
	}

	// 1.3.0 (P3/P7): the public IP belongs in PublicGatewayIP,
	// the address public DoT sources are synthesised — GatewayIP
	// is the in-network gateway address (172.22.0.1, from
	// Default()). The 1.2.0 line wrote the public IP into
	// GatewayIP, and the MigrateGatewayIP rewrite then dropped
	// it, so a fresh install left PublicGatewayIP empty and
	// public DoT synthesised the unreachable 172.22.0.1.
	if extras.DNS.PublicIP != "" {
		cfg.DNS.PublicGatewayIP = extras.DNS.PublicIP
	}
	if len(extras.DNS.RemoteUpstreams) > 0 {
		cfg.DNS.Upstream = append([]string(nil), extras.DNS.RemoteUpstreams...)
		cfg.DNS.RemoteUpstream = append([]string(nil), extras.DNS.RemoteUpstreams...)
	}
	// M29: the domestic upstream list must survive migration too —
	// the DoT race reads LocalUpstream (falling back to the
	// 223.5.5.5/119.29.29.29 defaults), so dropping .local_dns
	// silently reverted a customised domestic DNS to the defaults.
	if len(extras.DNS.LocalUpstreams) > 0 {
		cfg.DNS.LocalUpstream = append([]string(nil), extras.DNS.LocalUpstreams...)
	}
	if cfg.DNS.DoTListen == "" && (extras.DNS.Domain != "" || extras.DNS.PublicIP != "" || len(extras.DNS.RemoteUpstreams) > 0 || extras.DNS.ConfigYAML != "") {
		// The template hardcodes the DoT listener; there is no legacy
		// plaintext DNS listener to migrate.
		cfg.DNS.DoTListen = "0.0.0.0:853"
	}
	return nil
}

// splitDNSList splits a .remote_dns / .local_dns value. dns.sh writes
// these space-separated (and install.sh documents them comma-separated),
// so both separators are accepted.
func splitDNSList(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})
}

// normalizeUpstreams folds bare IPs to host:53 (the form internal/dns
// expects) and keeps explicit host:port entries. Invalid entries are
// skipped with a warning.
func normalizeUpstreams(raw []string, extras *MigratedExtras, source string) []string {
	var out []string
	seen := map[string]bool{}
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		normalised := item
		switch {
		case net.ParseIP(item) != nil:
			if strings.Contains(item, ":") {
				normalised = "[" + item + "]:53"
			} else {
				normalised = item + ":53"
			}
		default:
			host, port, err := net.SplitHostPort(item)
			if err != nil || host == "" || port == "" {
				extras.warn("%s: ignoring invalid upstream %q", source, item)
				continue
			}
			if _, err := strconv.Atoi(port); err != nil {
				extras.warn("%s: ignoring invalid upstream %q", source, item)
				continue
			}
			normalised = item
		}
		seen[normalised] = true
		out = append(out, normalised)
	}
	return out
}

func appendDedup(dst, src []string) []string {
	seen := map[string]bool{}
	for _, v := range dst {
		seen[v] = true
	}
	for _, v := range src {
		if !seen[v] {
			seen[v] = true
			dst = append(dst, v)
		}
	}
	return dst
}

type mosdnsRendered struct {
	remote    []string
	local     []string
	cacheSize int
	serverIP  string
	certFile  string
	keyFile   string
	dotListen string
}

var (
	mosdnsTagRe    = regexp.MustCompile(`^\s*-\s*tag:\s*(\S+)\s*$`)
	mosdnsAddrRe   = regexp.MustCompile(`^\s*-\s*addr:\s*(\S+)\s*$`)
	mosdnsSizeRe   = regexp.MustCompile(`^\s*size:\s*(\d+)\s*$`)
	mosdnsBlackRe  = regexp.MustCompile(`black_hole\s+(\S+)`)
	mosdnsCertRe   = regexp.MustCompile(`^\s*cert:\s*(\S+)\s*$`)
	mosdnsKeyRe    = regexp.MustCompile(`^\s*key:\s*(\S+)\s*$`)
	mosdnsListenRe = regexp.MustCompile(`^\s*listen:\s*"?([^"\s]+)"?\s*$`)
)

// parseMosDNSConfig extracts the recoverable facts from a rendered
// mosdns config.yaml with line matching only (no YAML dependency).
// Upstreams are bucketed by the plugin tag that precedes them; the
// hardcoded overseas fallback (local_overseas_fallback_forward) is
// deliberately excluded, it is not a local upstream.
func parseMosDNSConfig(path string) (mosdnsRendered, error) {
	var out mosdnsRendered
	f, err := os.Open(path)
	if err != nil {
		return out, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	tag := ""
	inDotServer := false
	for s.Scan() {
		line := s.Text()
		if m := mosdnsTagRe.FindStringSubmatch(line); m != nil {
			tag = m[1]
			inDotServer = tag == "dot_853"
			continue
		}
		if m := mosdnsAddrRe.FindStringSubmatch(line); m != nil {
			switch tag {
			case "remote_primary", "remote_secondary":
				out.remote = appendDedup(out.remote, []string{m[1]})
			case "local_primary_forward", "local_secondary_forward":
				out.local = appendDedup(out.local, []string{m[1]})
			}
			continue
		}
		if out.cacheSize == 0 {
			if m := mosdnsSizeRe.FindStringSubmatch(line); m != nil {
				if size, err := strconv.Atoi(m[1]); err == nil {
					out.cacheSize = size
				}
			}
		}
		if out.serverIP == "" {
			if m := mosdnsBlackRe.FindStringSubmatch(line); m != nil {
				if net.ParseIP(m[1]) != nil {
					out.serverIP = m[1]
				}
			}
		}
		if inDotServer {
			if m := mosdnsCertRe.FindStringSubmatch(line); m != nil {
				out.certFile = strings.Trim(m[1], `"'`)
			}
			if m := mosdnsKeyRe.FindStringSubmatch(line); m != nil {
				out.keyFile = strings.Trim(m[1], `"'`)
			}
			if m := mosdnsListenRe.FindStringSubmatch(line); m != nil {
				out.dotListen = m[1]
			}
		}
	}
	if err := s.Err(); err != nil {
		return out, err
	}
	return out, nil
}

// loadWireGuard reads /etc/wireguard/pgw-*.conf, one file per WireGuard
// exit, following exits.sh list_exit_names (symlinks skipped: they are
// runtime interface aliases, not exits) and mihomo-router-config.py
// wg_to_proxy (Interface/Peer sections, "#" comments). A config without
// a Peer endpoint or an IPv4 Interface address is skipped with a
// warning. Parsed exits are appended to Config.Egress as type
// "wireguard" unless a .type entry already defines the name.
func loadWireGuard(cfg *config.Config, dir string, extras *MigratedExtras) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			extras.missing(dir)
			return nil
		}
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, "pgw-") || !strings.HasSuffix(name, ".conf") {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		exitName := strings.TrimSuffix(strings.TrimPrefix(name, "pgw-"), ".conf")
		if exitName == "" || exitName == "local" || exitName == "smart" {
			continue
		}
		wg, err := parseWireGuardConf(filepath.Join(dir, name), exitName)
		if err != nil {
			extras.warn("wireguard: skipping %s: %v", name, err)
			continue
		}
		extras.WireGuard = append(extras.WireGuard, wg)
		mergeWireGuardEgress(cfg, wg, extras)
	}
	return nil
}

func mergeWireGuardEgress(cfg *config.Config, wg WireGuardExit, extras *MigratedExtras) {
	for i, e := range cfg.Egress {
		if e.Name != wg.Name {
			continue
		}
		if e.Type != "wireguard" {
			extras.warn("wireguard: exit %q already has type %q from .type, keeping it", wg.Name, e.Type)
			return
		}
		if cfg.Egress[i].Server == "" {
			cfg.Egress[i].Server = wg.Server
		}
		if cfg.Egress[i].Addr == "" {
			cfg.Egress[i].Addr = wg.Endpoint
		}
		return
	}
	cfg.Egress = append(cfg.Egress, config.EgressConfig{
		Name: wg.Name, Type: "wireguard", Server: wg.Server, Addr: wg.Endpoint,
	})
}

// parseWireGuardConf parses one WireGuard config file. Keys are matched
// case-insensitively, values are stripped of inline "#" comments, and
// only the first [Peer] section is used (wg_to_proxy reads a single
// peer the same way).
func parseWireGuardConf(path, name string) (WireGuardExit, error) {
	f, err := os.Open(path)
	if err != nil {
		return WireGuardExit{Name: name, Interface: wireGuardInterface(name), SourcePath: path, Port: 51820}, err
	}
	defer f.Close()
	return parseWireGuardReader(f, path, name)
}

// parseWireGuardReader parses one WireGuard config from r. Keys are
// matched case-insensitively, values are stripped of inline "#"
// comments, and only the first [Peer] section is used (wg_to_proxy
// reads a single peer the same way).
func parseWireGuardReader(r io.Reader, path, name string) (WireGuardExit, error) {
	wg := WireGuardExit{Name: name, Interface: wireGuardInterface(name), SourcePath: path, Port: 51820}
	iface := map[string]string{}
	peer := map[string]string{}
	section := ""
	s := bufio.NewScanner(r)
	for s.Scan() {
		line := strings.TrimSpace(strings.SplitN(s.Text(), "#", 2)[0])
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch section {
		case "interface":
			iface[key] = value
		case "peer":
			if _, exists := peer[key]; !exists {
				peer[key] = value
			}
		}
	}
	if err := s.Err(); err != nil {
		return wg, err
	}
	host, port := parseEndpoint(peer["endpoint"])
	if host == "" {
		return wg, fmt.Errorf("missing Peer Endpoint")
	}
	wg.Server, wg.Port = host, port
	if port == 51820 {
		wg.Endpoint = host + ":51820"
	} else {
		wg.Endpoint = host + ":" + strconv.Itoa(port)
	}
	if strings.HasPrefix(host, "[") || strings.Contains(host, ":") {
		wg.Endpoint = "[" + strings.Trim(host, "[]") + "]:" + strconv.Itoa(port)
	}
	addresses := splitComma(iface["address"])
	for _, addr := range addresses {
		ip, _, err := net.ParseCIDR(addr)
		if err != nil {
			if parsed := net.ParseIP(addr); parsed != nil {
				ip = parsed
			} else {
				continue
			}
		}
		if ip.To4() != nil {
			if wg.Address == "" {
				wg.Address = addr
			}
		} else if wg.IPv6 == "" {
			wg.IPv6 = addr
		}
	}
	if wg.Address == "" {
		return wg, fmt.Errorf("needs an IPv4 Interface Address")
	}
	wg.PrivateKey = iface["privatekey"]
	wg.PublicKey = peer["publickey"]
	wg.PresharedKey = peer["presharedkey"]
	wg.AllowedIPs = splitComma(peer["allowedips"])
	if wg.AllowedIPs == nil {
		wg.AllowedIPs = []string{"0.0.0.0/0"}
	}
	if v, err := strconv.Atoi(iface["mtu"]); err == nil {
		wg.MTU = v
	}
	if v, err := strconv.Atoi(peer["persistentkeepalive"]); err == nil {
		wg.PersistentKeepalive = v
	}
	return wg, nil
}

// parseEndpoint splits a WireGuard Endpoint the way
// mihomo-router-config.py parse_endpoint does: "[v6]:port" or
// "host:port", defaulting to port 51820 when the port is absent or not
// numeric.
func parseEndpoint(value string) (string, int) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", 51820
	}
	if strings.HasPrefix(value, "[") {
		if idx := strings.Index(value, "]:"); idx >= 0 {
			host := value[1:idx]
			port, err := strconv.Atoi(value[idx+2:])
			if err != nil {
				return host, 51820
			}
			return host, port
		}
		return strings.Trim(value, "[]"), 51820
	}
	host, portStr, _ := strings.Cut(value, ":")
	// rpartition semantics: the port is after the *last* colon, so a
	// bare IPv6 address without brackets has no usable port.
	if strings.Count(value, ":") > 1 {
		return value, 51820
	}
	if portStr == "" {
		return host, 51820
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return host, 51820
	}
	return host, port
}

// wireGuardInterface reproduces exits.sh exit_iface: short ASCII names
// get pgw-<name>, anything else gets pgw-<sha256(name)[:11]>.
func wireGuardInterface(name string) string {
	if matched, _ := regexp.MatchString(`^[A-Za-z0-9_-]{1,11}$`, name); matched {
		return "pgw-" + name
	}
	sum := sha256.Sum256([]byte(name))
	return "pgw-" + hex.EncodeToString(sum[:])[:11]
}

func splitComma(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func normalizeTarget(target string) string {
	if strings.EqualFold(strings.TrimSpace(target), "direct") || strings.EqualFold(strings.TrimSpace(target), "local") {
		return "DIRECT"
	}
	return strings.TrimSpace(target)
}
