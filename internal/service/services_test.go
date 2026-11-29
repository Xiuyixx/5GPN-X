package service

import (
	"strings"
	"testing"
)

func TestServicesNewSet(t *testing.T) {
	units := map[string]bool{}
	for _, s := range Services() {
		units[s.Unit] = true
	}
	for _, want := range []string{
		UnitGoRuntime, UnitIOSSocket, UnitIOSService,
		UnitTgBot, UnitUpdateRulesTimer, UnitUpdateRulesService, UnitCertbotTimer,
	} {
		if !units[want] {
			t.Fatalf("new service set missing %q", want)
		}
	}
	// Nothing the rewrite replaces may appear as a managed service.
	for _, gone := range []string{
		"mosdns.service", "sniproxy.service", "wa-shim.service",
		"5gpn-mihomo@.service", "5gpn-exit.service", "5gpn-ios-profile.service",
		"quic-proxy.service",
	} {
		if units[gone] {
			t.Fatalf("new service set must not contain replaced unit %q", gone)
		}
	}
}

func TestReplacementsCoverEveryRemovedService(t *testing.T) {
	// Every removed unit must be explained by exactly the mapping table,
	// and every mapping entry must name its owning module.
	olds := map[string]bool{}
	for _, r := range Replacements() {
		if r.Old == "" || r.New == "" || r.Owner == "" || r.Note == "" {
			t.Fatalf("incomplete replacement entry: %+v", r)
		}
		olds[r.Old] = true
	}
	for _, removed := range []string{"mosdns", "sniproxy", "wa-shim", "mihomo", "tgbot.py", "ios-http.py", "quic-proxy.go", "update-mosdns-rules.sh"} {
		found := false
		for old := range olds {
			if strings.Contains(old, removed) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("no replacement entry covers %q", removed)
		}
	}
	// mihomo/sing-box must be owned by M13, not by this package.
	for _, r := range Replacements() {
		if strings.Contains(r.Old, "mihomo") && !strings.Contains(r.Owner, "M13") {
			t.Fatalf("mihomo replacement must be owned by M13, got %q", r.Owner)
		}
		if strings.Contains(r.Old, "mihomo") && !strings.Contains(r.New, "singbox") {
			t.Fatalf("mihomo replacement must name sing-box, got %q", r.New)
		}
	}
	for _, unit := range RemovedUnits() {
		if !strings.HasSuffix(unit, ".service") {
			t.Fatalf("removed unit %q should be a .service", unit)
		}
	}
}

func TestConfigDefaults(t *testing.T) {
	cfg := Config{}.WithDefaults()
	checks := map[string]string{
		"BaseDir":           cfg.BaseDir,
		"BinDir":            cfg.BinDir,
		"ConfDir":           cfg.ConfDir,
		"WWWDir":            cfg.WWWDir,
		"SystemdDir":        cfg.SystemdDir,
		"GoBinary":          cfg.GoBinary,
		"GoConfigPath":      cfg.GoConfigPath,
		"QUICDNSFile":       cfg.QUICDNSFile,
		"UpdateRulesScript": cfg.UpdateRulesScript,
		"RenewalHooksDir":   cfg.RenewalHooksDir,
		"TgBotEnvFile":      cfg.TgBotEnvFile,
		"MgmtPath":          cfg.MgmtPath,
	}
	wants := map[string]string{
		"BaseDir":           "/opt/5gpn",
		"BinDir":            "/opt/5gpn/bin",
		"ConfDir":           "/opt/5gpn/etc",
		"WWWDir":            "/opt/5gpn/www",
		"SystemdDir":        "/etc/systemd/system",
		"GoBinary":          "/opt/5gpn/bin/5gpn-go",
		"GoConfigPath":      "/opt/5gpn/etc/5gpn-go.json",
		"QUICDNSFile":       "/var/lib/5gpn-quic/remote-dns",
		"UpdateRulesScript": "/opt/5gpn/bin/5gpn-ctl --update-rules",
		"RenewalHooksDir":   "/etc/letsencrypt/renewal-hooks",
		"TgBotEnvFile":      "/opt/5gpn/etc/tgbot.env",
		"MgmtPath":          "/opt/5gpn/bin/5gpn-ctl",
	}
	for k, want := range wants {
		if checks[k] != want {
			t.Fatalf("Config.%s = %q, want %q", k, checks[k], want)
		}
	}
	if cfg.IOSProfilePort != 8111 {
		t.Fatalf("IOSProfilePort = %d, want 8111", cfg.IOSProfilePort)
	}
	if cfg.ServiceUser != "pxout" || cfg.GoUser != "root" {
		t.Fatalf("users = %q/%q, want pxout/root", cfg.ServiceUser, cfg.GoUser)
	}
}
