package install

import (
	"strings"
	"testing"
)

func TestGatewayUnit(t *testing.T) {
	u := GatewayUnit(GatewayUnitConfig{
		Binary:         "/opt/5gpn/bin/5gpn-go",
		ConfigPath:     "/opt/5gpn/etc/5gpn.yaml",
		OffsetPath:     "/opt/5gpn/etc/offset.json",
		User:           "root",
		ReadWritePaths: nil,
	})
	if !strings.Contains(u, "ExecStart=/opt/5gpn/bin/5gpn-go run") {
		t.Errorf("gateway unit ExecStart wrong:\n%s", u)
	}
	if !strings.Contains(u, "PGW_GO_CONFIG=/opt/5gpn/etc/5gpn.yaml") {
		t.Errorf("gateway unit missing PGW_GO_CONFIG:\n%s", u)
	}
	if !strings.Contains(u, "User=root") {
		t.Errorf("gateway unit should run as root:\n%s", u)
	}
	if !strings.Contains(u, "ProtectSystem=full") {
		t.Errorf("gateway unit should harden with ProtectSystem=full:\n%s", u)
	}
	// P7: sandbox hardening + the pressure-measured MemoryMax.
	for _, want := range []string{
		"ProtectHome=true",
		"PrivateTmp=true",
		"PrivateDevices=true",
		"LimitNOFILE=65535",
		"MemoryMax=384M",
		"StartLimitBurst=5",
		"StartLimitIntervalSec=60",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("gateway unit missing %q:\n%s", want, u)
		}
	}
	// N6: the unit must reload (SIGHUP) instead of restarting so
	// a rule/exit change applies without dropping connections.
	if !strings.Contains(u, "ExecReload=/bin/kill -HUP $MAINPID") {
		t.Errorf("gateway unit must reload with SIGHUP (N6 hot reload):\n%s", u)
	}
	for _, dir := range []string{"/opt/5gpn", "/etc/5gpn", "/etc/mosdns", "/var/lib/5gpn", "/var/log/5gpn"} {
		if !strings.Contains(u, dir) {
			t.Errorf("gateway unit ReadWritePaths missing %s:\n%s", dir, u)
		}
	}
	if !strings.Contains(u, "After=network-online.target") {
		t.Errorf("gateway unit should order after network-online:\n%s", u)
	}
}

func TestMihomoUnit(t *testing.T) {
	u := MihomoUnit(MihomoUnitConfig{})
	for _, want := range []string{
		"ExecStart=/opt/5gpn/bin/mihomo -d /var/lib/5gpn/mihomo/%i -f /opt/5gpn/etc/mihomo/%i.yaml",
		"StateDirectory=5gpn/mihomo/%i", "StateDirectoryMode=0700", "UMask=0077", "Restart=on-failure",
		"ProtectSystem=strict", "PrivateTmp=true", "ProtectHome=true", "PrivateDevices=true", "NoNewPrivileges=true", "MemoryMax=192M", "GOGC=50", "GOMEMLIMIT=128MiB",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("Mihomo unit missing %q:\n%s", want, u)
		}
	}
	if strings.Contains(u, "ReadWritePaths=") || strings.Contains(u, "5gpn-go.service") {
		t.Fatalf("bridge must not write config or depend on gateway: %s", u)
	}
}

func TestMihomoUnitCustomConfigDirUnderEtc(t *testing.T) {
	u := MihomoUnit(MihomoUnitConfig{Binary: "/srv/mihomo", ConfigDir: "/etc/5gpn/mihomo"})
	if !strings.Contains(u, "ExecStart=/srv/mihomo -d /var/lib/5gpn/mihomo/%i -f /etc/5gpn/mihomo/%i.yaml") {
		t.Errorf("custom paths ignored: %s", u)
	}
}

func TestMihomoUnitName(t *testing.T) {
	if got := MihomoUnitName("tokyo"); got != "5gpn-mihomo@tokyo.service" {
		t.Errorf("MihomoUnitName = %q", got)
	}
}
