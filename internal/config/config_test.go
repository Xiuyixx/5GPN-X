package config

import (
	"path/filepath"
	"testing"
)

func TestConfigRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	want := Default()
	want.Apps["chatgpt"] = "DIRECT"
	want.DNS.PublicGatewayIP = "203.0.113.27"
	if err := want.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Apps["chatgpt"] != "DIRECT" || got.Final != "direct" {
		t.Fatalf("round trip mismatch: %#v", got)
	}
	if got.DNS.PublicGatewayIP != "203.0.113.27" {
		t.Fatalf("round trip public_gateway_ip = %q, want 203.0.113.27", got.DNS.PublicGatewayIP)
	}
	// Default leaves it empty: an unset public gateway follows
	// GatewayIP (172.22.0.1) until deployment sets it.
	if d := Default(); d.DNS.PublicGatewayIP != "" || d.DNS.GatewayIP != DefaultGatewayIP {
		t.Fatalf("Default DNS gateway = %+v, want gateway_ip %q, public_gateway_ip empty", d.DNS, DefaultGatewayIP)
	}
}

// TestDefaultFreshInstall pins defect 3: a fresh install's config
// must already carry a DNS listen address (dns.Config.Validate
// rejects an empty one, which restarted the gateway forever) and
// QUIC enabled, matching the README (in-process QUIC on UDP :443).
func TestDefaultFreshInstall(t *testing.T) {
	cfg := Default()
	if cfg.DNS.DNSListen != DefaultDNSListen || cfg.DNS.DNSListen == "" {
		t.Errorf("Default DNSListen = %q, want %q", cfg.DNS.DNSListen, DefaultDNSListen)
	}
	if !cfg.QUIC.Enabled {
		t.Error("Default QUIC.Enabled = false, want true")
	}
	if cfg.QUIC.Listen != DefaultQUICListen {
		t.Errorf("Default QUIC.Listen = %q, want %q", cfg.QUIC.Listen, DefaultQUICListen)
	}
	if cfg.QUIC.DNSFile != DefaultQUICDNSFile {
		t.Errorf("Default QUIC.DNSFile = %q, want %q", cfg.QUIC.DNSFile, DefaultQUICDNSFile)
	}
}

// TestIPv4PreferredDefault (D50): prefer_ipv4 unset means true
// (upstream default), an explicit false opts out, and the key
// round-trips through JSON.
func TestIPv4PreferredDefault(t *testing.T) {
	if !Default().IPv4Preferred() {
		t.Fatal("unset prefer_ipv4 must mean true")
	}
	off := false
	cfg := Default()
	cfg.PreferIPv4 = &off
	if cfg.IPv4Preferred() {
		t.Fatal("prefer_ipv4=false must opt out")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.IPv4Preferred() {
		t.Fatal("prefer_ipv4=false must survive a round trip")
	}
	// H1: the DoT public rate limit is durable config too.
	cfg.DNS.PublicRatePerMin = 120
	cfg.DNS.PublicRateBurst = 50
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(path); err != nil {
		t.Fatal(err)
	} else if got.DNS.PublicRatePerMin != 120 || got.DNS.PublicRateBurst != 50 {
		t.Fatalf("rate limit round trip = %d/%d, want 120/50", got.DNS.PublicRatePerMin, got.DNS.PublicRateBurst)
	}
}

// TestMigrateDefaultExit pins the smart-mode removal migration:
// a config written before default_exit existed derives it from
// Final, and a legacy "smart" FINAL becomes a local default.
func TestMigrateGatewayIPPreservesPublicIP(t *testing.T) {
	// A config that still carries a public-IP gateway IP
	// migrates GatewayIP to the in-network address, and the
	// public IP is preserved into PublicGatewayIP instead of
	// being dropped (the 1.2.4 bug: public DoT then synthesised
	// the unreachable 172.22.0.1). Any public value migrates,
	// not just one exact legacy address.
	cfg := Default()
	cfg.DNS.GatewayIP = "203.0.113.27"
	got, changed := MigrateGatewayIP(cfg)
	if !changed {
		t.Fatal("MigrateGatewayIP should report a change for a public GatewayIP")
	}
	if got.DNS.GatewayIP != DefaultGatewayIP {
		t.Fatalf("GatewayIP = %q, want %q", got.DNS.GatewayIP, DefaultGatewayIP)
	}
	if got.DNS.PublicGatewayIP != "203.0.113.27" {
		t.Fatalf("PublicGatewayIP = %q, want %q (public value preserved)", got.DNS.PublicGatewayIP, "203.0.113.27")
	}
	// An already-set PublicGatewayIP is never clobbered.
	cfg.DNS.PublicGatewayIP = "203.0.113.9"
	got, _ = MigrateGatewayIP(cfg)
	if got.DNS.PublicGatewayIP != "203.0.113.9" {
		t.Fatalf("PublicGatewayIP = %q, want 203.0.113.9 (operator value kept)", got.DNS.PublicGatewayIP)
	}
	// A private GatewayIP value is left untouched, as is a
	// loopback or non-IP value.
	for _, v := range []string{"172.22.0.9", "10.0.0.9", "127.0.0.1", "not-an-ip"} {
		cfg = Default()
		cfg.DNS.GatewayIP = v
		if _, changed := MigrateGatewayIP(cfg); changed {
			t.Fatalf("MigrateGatewayIP should not touch non-public GatewayIP %q", v)
		}
	}
	// Another public value migrates the same way.
	cfg = Default()
	cfg.DNS.GatewayIP = "198.51.100.7"
	if got, changed := MigrateGatewayIP(cfg); !changed || got.DNS.PublicGatewayIP != "198.51.100.7" {
		t.Fatalf("MigrateGatewayIP(198.51.100.7) = %+v, changed=%v, want migration preserving the public IP", got.DNS, changed)
	}
}

func TestMigrateDefaultExit(t *testing.T) {
	cases := []struct {
		name      string
		in        Config
		wantDef   string
		wantFinal string
	}{
		{"live server: smart final, local only", Config{Final: "smart"}, "local", "DIRECT"},
		{"named final", Config{Final: "node1"}, "node1", "node1"},
		{"direct final", Config{Final: "DIRECT"}, "local", "DIRECT"},
		{"explicit default wins over smart final", Config{Final: "smart", DefaultExit: "node1"}, "node1", "node1"},
		{"legacy default value", Config{Final: "DIRECT", DefaultExit: "smart"}, "local", "DIRECT"},
		{"smart default with named final", Config{Final: "node1", DefaultExit: "smart"}, "local", "DIRECT"},
		{"already migrated", Config{Final: "node1", DefaultExit: "node1"}, "node1", "node1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := MigrateDefaultExit(tc.in)
			if got.DefaultExit != tc.wantDef || got.Final != tc.wantFinal {
				t.Fatalf("MigrateDefaultExit(%+v) = default_exit %q final %q, want %q / %q",
					tc.in, got.DefaultExit, got.Final, tc.wantDef, tc.wantFinal)
			}
		})
	}
	// An empty Final is left alone: callers that require one
	// (e.g. ReadExistingConfig) must still detect it as missing.
	if got, _ := MigrateDefaultExit(Config{}); got.Final != "" || got.DefaultExit != "local" {
		t.Fatalf("MigrateDefaultExit(empty) = %+v, want Final empty, DefaultExit local", got)
	}
	if got := FinalForDefaultExit("local"); got != "DIRECT" {
		t.Fatalf("FinalForDefaultExit(local) = %q, want DIRECT", got)
	}
	if got := DefaultExitForFinal("smart"); got != "local" {
		t.Fatalf("DefaultExitForFinal(smart) = %q, want local", got)
	}
}
