package migrate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// emptyPaths points every optional legacy source at a nonexistent
// directory so tests never read the real /etc layout.
func emptyPaths(t *testing.T, conf, exits, rules string) Paths {
	t.Helper()
	scratch := filepath.Join(t.TempDir(), "absent")
	return Paths{
		ConfDir: conf, ExitsDir: exits, Rules: rules,
		PolicyMap:    filepath.Join(scratch, "policy-map.conf"),
		BotEnv:       filepath.Join(scratch, "tgbot.env"),
		MosDNSDir:    filepath.Join(scratch, "mosdns"),
		WireGuardDir: filepath.Join(scratch, "wireguard"),
	}
}

func TestLoadLegacyPreservesExitRulesAndApps(t *testing.T) {
	root := t.TempDir()
	conf, exits := filepath.Join(root, "etc"), filepath.Join(root, "exits")
	if err := os.MkdirAll(conf, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(exits, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf, "current-exit"), []byte("WTT\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(exits, "WTT.type"), []byte("socks5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := filepath.Join(root, "rules.conf")
	data := "# 5GPN-APP chatgpt\nDOMAIN-SUFFIX,openai.com,direct\nDOMAIN-SUFFIX,example.com,WTT\n"
	if err := os.WriteFile(rules, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, extras, err := LoadLegacy(emptyPaths(t, conf, exits, rules))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Final != "WTT" || cfg.Apps["chatgpt"] != "DIRECT" || len(cfg.Rules) != 2 {
		t.Fatalf("bad migration: %#v", cfg)
	}
	// The optional sources were pointed at absent dirs: they must be
	// reported, not fatal.
	if len(extras.Missing) == 0 {
		t.Fatalf("expected missing legacy files to be reported: %#v", extras)
	}
}

func TestLoadLegacyAcceptsFinalLine(t *testing.T) {
	root := t.TempDir()
	rules := filepath.Join(root, "rules.conf")
	writeFile(t, rules, "DOMAIN-SUFFIX,example.com,WTT\nFINAL,WTT\n")
	cfg, _, err := LoadLegacy(emptyPaths(t, filepath.Join(root, "etc"), filepath.Join(root, "exits"), rules))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Rules) != 2 || cfg.Rules[1] != "FINAL,WTT" {
		t.Fatalf("FINAL line not preserved: %#v", cfg.Rules)
	}
}

func TestLoadLegacyFullMigration(t *testing.T) {
	root := t.TempDir()
	conf := filepath.Join(root, "opt", "5gpn", "etc")
	exitsDir := filepath.Join(root, "etc", "5gpn", "exits")
	rulesPath := filepath.Join(root, "etc", "5gpn", "rules.conf")
	mosdnsDir := filepath.Join(root, "etc", "mosdns")
	wgDir := filepath.Join(root, "etc", "wireguard")

	writeFile(t, filepath.Join(conf, "current-exit"), "WG1\n")
	writeFile(t, filepath.Join(conf, "tgbot.env"),
		"TG_BOT_TOKEN=\"123456:ABC-def_ghi\"\nTG_ADMIN_IDS=111, 222 bad-id\nMGMT=/opt/5gpn/bin/5gpn-ctl\nTG_STATE_FILE=/var/lib/5gpn/tgbot-state.json\n")
	writeFile(t, filepath.Join(exitsDir, "WTT.type"), "socks5\n")
	writeFile(t, filepath.Join(exitsDir, "WG1.type"), "wireguard\n")
	writeFile(t, rulesPath,
		"# 5GPN-APP chatgpt\nDOMAIN-SUFFIX,openai.com,direct\nDOMAIN-SUFFIX,example.com,WTT\nFINAL,WG1\n")
	writeFile(t, filepath.Join(root, "etc", "5gpn", "policy-map.conf"),
		"# category -> target\nProxy=WG1\nSpeedtest=direct\nAds=block\nStale=NoSuchExit\nbad line without equals\n")
	writeFile(t, filepath.Join(mosdnsDir, ".domain"), "dns.example.com\n")
	writeFile(t, filepath.Join(mosdnsDir, ".remote_dns"), "1.1.1.1, 8.8.8.8 9.9.9.9\n")
	writeFile(t, filepath.Join(mosdnsDir, ".local_dns"), "101.226.4.6 218.30.118.6\n")
	writeFile(t, filepath.Join(mosdnsDir, ".public_ip"), "203.0.113.7\n")
	writeFile(t, filepath.Join(mosdnsDir, ".cache_size"), "20000\n")
	writeFile(t, filepath.Join(mosdnsDir, "config.yaml"),
		"plugins:\n  - tag: remote_primary\n    type: forward\n    args:\n      upstreams:\n        - addr: 1.1.1.1:53\n  - tag: remote_cache\n    type: cache\n    args:\n      size: 99999\n  - tag: dot_853\n    type: tcp_server\n    args:\n      listen: \"0.0.0.0:853\"\n      cert: /etc/mosdns/certs/fullchain.pem\n      key: /etc/mosdns/certs/privkey.pem\n")
	writeFile(t, filepath.Join(mosdnsDir, "certs", "fullchain.pem"), "CERT")
	writeFile(t, filepath.Join(mosdnsDir, "certs", "privkey.pem"), "KEY")
	writeFile(t, filepath.Join(wgDir, "pgw-WG1.conf"),
		"# comment\n[Interface]\nPrivateKey = WGPRIVKEY==\nAddress = 10.8.0.2/32, fd00::2/128\nMTU = 1400\n[Peer]\nPublicKey = WGPEERPUBKEY=\nEndpoint = 198.51.100.10:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n")
	writeFile(t, filepath.Join(wgDir, "pgw-WG2.conf"),
		"[Interface]\nPrivateKey = OTHERPRIV==\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = OTHERPUB=\nEndpoint = wg.example.com\nAllowedIPs = 0.0.0.0/0\n")

	// Snapshot every fixture file: migration must be read-only.
	before := map[string][]byte{}
	if err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		before[path] = data
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	p := Paths{
		ConfDir: conf, ExitsDir: exitsDir, Rules: rulesPath,
		PolicyMap: filepath.Join(root, "etc", "5gpn", "policy-map.conf"),
		BotEnv:    filepath.Join(conf, "tgbot.env"), MosDNSDir: mosdnsDir, WireGuardDir: wgDir,
	}
	cfg, extras, err := LoadLegacy(p)
	if err != nil {
		t.Fatal(err)
	}

	// Config: exits (DIRECT + .type entries + WG-only entry), final, apps.
	if cfg.Final != "WG1" {
		t.Fatalf("final = %q, want WG1", cfg.Final)
	}
	egress := map[string]string{}
	for _, e := range cfg.Egress {
		egress[e.Name] = e.Type
	}
	if egress["DIRECT"] != "direct" || egress["WTT"] != "socks5" || egress["WG1"] != "wireguard" || egress["WG2"] != "wireguard" {
		t.Fatalf("egress = %#v", cfg.Egress)
	}
	for _, e := range cfg.Egress {
		if e.Name == "WG1" && (e.Server != "198.51.100.10" || e.Addr != "198.51.100.10:51820") {
			t.Fatalf("WG1 egress endpoint not merged: %#v", e)
		}
		if e.Name == "WG2" && (e.Server != "wg.example.com" || e.Addr != "wg.example.com:51820") {
			t.Fatalf("WG2 default port not applied: %#v", e)
		}
	}
	if cfg.Apps["chatgpt"] != "DIRECT" || len(cfg.Rules) != 3 || cfg.Rules[2] != "FINAL,WG1" {
		t.Fatalf("rules/apps = %#v %#v", cfg.Rules, cfg.Apps)
	}

	// Config.Bot from tgbot.env.
	if cfg.Bot.Token != "123456:ABC-def_ghi" {
		t.Fatalf("bot token = %q", cfg.Bot.Token)
	}
	if len(cfg.Bot.Admins) != 2 || cfg.Bot.Admins[0] != 111 || cfg.Bot.Admins[1] != 222 {
		t.Fatalf("bot admins = %v", cfg.Bot.Admins)
	}

	// Config.DNS from mosdns state: the public IP lands in
	// PublicGatewayIP, GatewayIP stays the in-network address.
	if cfg.DNS.PublicGatewayIP != "203.0.113.7" || cfg.DNS.GatewayIP != "172.22.0.1" || cfg.DNS.DoTListen != "0.0.0.0:853" {
		t.Fatalf("dns = %#v", cfg.DNS)
	}
	if len(cfg.DNS.Upstream) != 3 || cfg.DNS.Upstream[0] != "1.1.1.1:53" || cfg.DNS.Upstream[2] != "9.9.9.9:53" {
		t.Fatalf("dns upstream = %v", cfg.DNS.Upstream)
	}
	// M29: the split upstream lists survive migration too — the
	// DoT race reads LocalUpstream, so a customised .local_dns
	// must not silently revert to the defaults.
	if len(cfg.DNS.RemoteUpstream) != 3 || cfg.DNS.RemoteUpstream[0] != "1.1.1.1:53" || cfg.DNS.RemoteUpstream[2] != "9.9.9.9:53" {
		t.Fatalf("dns remote upstream = %v", cfg.DNS.RemoteUpstream)
	}
	if len(cfg.DNS.LocalUpstream) != 2 || cfg.DNS.LocalUpstream[0] != "101.226.4.6:53" || cfg.DNS.LocalUpstream[1] != "218.30.118.6:53" {
		t.Fatalf("dns local upstream = %v", cfg.DNS.LocalUpstream)
	}
	if cfg.DNS.CertFile != "/etc/mosdns/certs/fullchain.pem" || cfg.DNS.KeyFile != "/etc/mosdns/certs/privkey.pem" {
		t.Fatalf("dns certs = %#v", cfg.DNS)
	}

	// Extras: policy-map (raw + normalised).
	if extras.Policy["Proxy"] != "WG1" || extras.Policy["Speedtest"] != "direct" || extras.Policy["Ads"] != "block" {
		t.Fatalf("policy = %#v", extras.Policy)
	}
	if extras.PolicyNormalized["Speedtest"] != "DIRECT" || extras.PolicyNormalized["Ads"] != "REJECT" || extras.PolicyNormalized["Proxy"] != "WG1" {
		t.Fatalf("policy normalised = %#v", extras.PolicyNormalized)
	}
	if len(extras.Policy) != 4 {
		t.Fatalf("malformed policy line should be skipped, got %#v", extras.Policy)
	}

	// Extras: bot paths and the invalid admin id.
	if extras.Bot.MGMT != "/opt/5gpn/bin/5gpn-ctl" || extras.Bot.StateFile != "/var/lib/5gpn/tgbot-state.json" {
		t.Fatalf("bot extras = %#v", extras.Bot)
	}
	if len(extras.Bot.InvalidAdminIDs) != 1 || extras.Bot.InvalidAdminIDs[0] != "bad-id" {
		t.Fatalf("invalid admins = %#v", extras.Bot.InvalidAdminIDs)
	}

	// Extras: mosdns. .cache_size (20000) wins over config.yaml (99999).
	if extras.DNS.Domain != "dns.example.com" || extras.DNS.PublicIP != "203.0.113.7" {
		t.Fatalf("dns extras = %#v", extras.DNS)
	}
	if extras.DNS.CacheSize != 20000 || !extras.DNS.CacheSizeSet {
		t.Fatalf("cache size = %d set=%v", extras.DNS.CacheSize, extras.DNS.CacheSizeSet)
	}
	if len(extras.DNS.LocalUpstreams) != 2 || extras.DNS.LocalUpstreams[0] != "101.226.4.6:53" {
		t.Fatalf("local upstreams = %v", extras.DNS.LocalUpstreams)
	}
	if extras.DNS.ConfigYAML == "" {
		t.Fatalf("config.yaml path not recorded: %#v", extras.DNS)
	}

	// Extras: WireGuard details, including secrets and interface names.
	if len(extras.WireGuard) != 2 {
		t.Fatalf("wireguard = %#v", extras.WireGuard)
	}
	wg1 := extras.WireGuard[0]
	if wg1.Name != "WG1" || wg1.Interface != "pgw-WG1" || wg1.Address != "10.8.0.2/32" || wg1.IPv6 != "fd00::2/128" {
		t.Fatalf("wg1 = %#v", wg1)
	}
	if wg1.PrivateKey != "WGPRIVKEY==" || wg1.PublicKey != "WGPEERPUBKEY=" || wg1.MTU != 1400 || wg1.PersistentKeepalive != 25 {
		t.Fatalf("wg1 secrets/params = %#v", wg1)
	}
	if len(wg1.AllowedIPs) != 2 || wg1.AllowedIPs[0] != "0.0.0.0/0" {
		t.Fatalf("wg1 allowed ips = %v", wg1.AllowedIPs)
	}

	// Warnings: unknown policy target + malformed lines + invalid admin.
	joined := strings.Join(extras.Warnings, "\n")
	for _, want := range []string{"NoSuchExit", "bad-id", "malformed"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("warnings missing %q: %v", want, extras.Warnings)
		}
	}
	if len(extras.Missing) != 0 {
		t.Fatalf("nothing should be missing in the full fixture: %v", extras.Missing)
	}

	// Read-only: fixture files byte-identical after migration.
	for path, want := range before {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Fatalf("migration modified legacy file %s", path)
		}
	}
}

func TestLoadLegacyMissingFilesTolerated(t *testing.T) {
	root := t.TempDir()
	// Only rules.conf exists; everything else is absent.
	rules := filepath.Join(root, "rules.conf")
	writeFile(t, rules, "DOMAIN-SUFFIX,example.com,direct\n")
	absent := filepath.Join(root, "absent")
	p := Paths{
		ConfDir: filepath.Join(absent, "etc"), ExitsDir: filepath.Join(absent, "exits"), Rules: rules,
		PolicyMap:    filepath.Join(absent, "policy-map.conf"),
		BotEnv:       filepath.Join(absent, "tgbot.env"),
		MosDNSDir:    filepath.Join(absent, "mosdns"),
		WireGuardDir: filepath.Join(absent, "wireguard"),
	}
	cfg, extras, err := LoadLegacy(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Final != "DIRECT" || len(cfg.Egress) != 1 || cfg.Egress[0].Name != "DIRECT" {
		t.Fatalf("partial migration should yield DIRECT-only defaults: %#v", cfg)
	}
	if len(cfg.Rules) != 1 {
		t.Fatalf("rules = %#v", cfg.Rules)
	}
	if len(extras.Missing) < 5 {
		t.Fatalf("missing files should be reported: %v", extras.Missing)
	}
	// Defaults that come from the legacy tools, not from thin air.
	if extras.Bot.MGMT != "/opt/5gpn/bin/5gpn-ctl" || extras.Bot.StateFile != "/var/lib/5gpn/tgbot-state.json" {
		t.Fatalf("bot defaults = %#v", extras.Bot)
	}
	if extras.DNS.CacheSize != 500000 || extras.DNS.CacheSizeSet {
		t.Fatalf("cache size fallback = %d set=%v", extras.DNS.CacheSize, extras.DNS.CacheSizeSet)
	}
}

func TestLoadLegacyMosDNSConfigYAMLFallback(t *testing.T) {
	root := t.TempDir()
	mosdnsDir := filepath.Join(root, "mosdns")
	// No .domain / .remote_dns / .local_dns / .public_ip / .cache_size:
	// everything must come from the rendered config.yaml instead.
	writeFile(t, filepath.Join(mosdnsDir, "config.yaml"),
		"plugins:\n"+
			"  - tag: remote_primary\n    type: forward\n    args:\n      upstreams:\n        - addr: 1.1.1.1:53\n        - addr: 8.8.8.8:53\n"+
			"  - tag: remote_secondary\n    type: forward\n    args:\n      upstreams:\n        - addr: 9.9.9.9:53\n"+
			"  - tag: local_primary_forward\n    type: forward\n    args:\n      upstreams:\n        - addr: 101.226.4.6:53\n"+
			"  - tag: local_overseas_fallback_forward\n    type: forward\n    args:\n      upstreams:\n        - addr: 22.22.22.22:53\n"+
			"  - tag: remote_cache\n    type: cache\n    args:\n      size: 12345\n"+
			"  - tag: private_client\n    type: sequence\n    args:\n      - matches:\n          - qname $override_proxy_domains\n        exec: black_hole 203.0.113.9\n"+
			"  - tag: dot_853\n    type: tcp_server\n    args:\n      listen: \"0.0.0.0:853\"\n      cert: /etc/mosdns/certs/fullchain.pem\n      key: /etc/mosdns/certs/privkey.pem\n")
	p := emptyPaths(t, filepath.Join(root, "etc"), filepath.Join(root, "exits"), filepath.Join(root, "rules.conf"))
	p.MosDNSDir = mosdnsDir
	cfg, extras, err := LoadLegacy(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(extras.DNS.RemoteUpstreams) != 3 || extras.DNS.RemoteUpstreams[2] != "9.9.9.9:53" {
		t.Fatalf("remote from config.yaml = %v", extras.DNS.RemoteUpstreams)
	}
	if len(extras.DNS.LocalUpstreams) != 1 || extras.DNS.LocalUpstreams[0] != "101.226.4.6:53" {
		t.Fatalf("local from config.yaml = %v (22.22.22.22 fallback must be excluded)", extras.DNS.LocalUpstreams)
	}
	if extras.DNS.CacheSize != 12345 || extras.DNS.PublicIP != "203.0.113.9" {
		t.Fatalf("dns fallback = %#v", extras.DNS)
	}
	// The public IP from the rendered config lands in
	// PublicGatewayIP; GatewayIP stays the in-network address.
	if cfg.DNS.PublicGatewayIP != "203.0.113.9" || cfg.DNS.GatewayIP != "172.22.0.1" || cfg.DNS.CertFile != "/etc/mosdns/certs/fullchain.pem" {
		t.Fatalf("cfg dns = %#v", cfg.DNS)
	}
}

func TestLoadLegacyInvalidRuleStillFails(t *testing.T) {
	root := t.TempDir()
	rules := filepath.Join(root, "rules.conf")
	writeFile(t, rules, "NOT-A-RULE\n")
	if _, _, err := LoadLegacy(emptyPaths(t, filepath.Join(root, "etc"), filepath.Join(root, "exits"), rules)); err == nil {
		t.Fatal("malformed rules.conf line should still fail the migration")
	}
}

func TestLoadLegacyWireGuardSkipsBrokenAndSymlink(t *testing.T) {
	root := t.TempDir()
	wgDir := filepath.Join(root, "wireguard")
	writeFile(t, filepath.Join(wgDir, "pgw-good.conf"),
		"[Interface]\nPrivateKey = K==\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = P=\nEndpoint = 198.51.100.1:51820\n")
	writeFile(t, filepath.Join(wgDir, "pgw-broken.conf"),
		"[Interface]\nPrivateKey = K==\nAddress = 10.0.0.3/32\n[Peer]\nPublicKey = P=\n")
	writeFile(t, filepath.Join(wgDir, "pgw-verylongexitname.conf"),
		"[Interface]\nPrivateKey = K==\nAddress = 10.0.0.4/32\n[Peer]\nPublicKey = P=\nEndpoint = 198.51.100.2\n")
	if err := os.Symlink(filepath.Join(wgDir, "pgw-good.conf"), filepath.Join(wgDir, "pgw-alias.conf")); err != nil {
		t.Fatal(err)
	}
	p := emptyPaths(t, filepath.Join(root, "etc"), filepath.Join(root, "exits"), filepath.Join(root, "rules.conf"))
	p.WireGuardDir = wgDir
	cfg, extras, err := LoadLegacy(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(extras.WireGuard) != 2 {
		t.Fatalf("wireguard = %#v (broken skipped, symlink alias skipped)", extras.WireGuard)
	}
	for _, wg := range extras.WireGuard {
		if wg.Name == "verylongexitname" {
			if wg.Interface == "pgw-verylongexitname" || !strings.HasPrefix(wg.Interface, "pgw-") || len(wg.Interface) != 15 {
				t.Fatalf("long name interface should be hashed pgw-<11 hex>: %q", wg.Interface)
			}
			if wg.Endpoint != "198.51.100.2:51820" {
				t.Fatalf("default WG port not applied: %q", wg.Endpoint)
			}
		}
	}
	names := map[string]bool{}
	for _, e := range cfg.Egress {
		names[e.Name] = true
	}
	if !names["good"] || names["broken"] || names["alias"] {
		t.Fatalf("egress = %#v", cfg.Egress)
	}
	if len(extras.Warnings) == 0 {
		t.Fatalf("broken WG config should warn: %#v", extras)
	}
}
