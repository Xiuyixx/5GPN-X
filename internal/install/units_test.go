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

func TestSingBoxUnit(t *testing.T) {
	u := SingBoxUnit(SingBoxUnitConfig{
		Binary:    "/opt/5gpn/bin/sing-box",
		ConfigDir: "/opt/5gpn/etc/sing-box",
		LogDir:    "/var/log/5gpn",
	})
	if !strings.Contains(u, "ExecStart=/opt/5gpn/bin/sing-box run -c /opt/5gpn/etc/sing-box/%i.json") {
		t.Errorf("sing-box unit ExecStart wrong:\n%s", u)
	}
	if !strings.Contains(u, "User=pxout") {
		t.Errorf("sing-box unit should run as pxout:\n%s", u)
	}
	if !strings.Contains(u, "ProtectSystem=full") {
		t.Errorf("sing-box unit should harden with ProtectSystem=full:\n%s", u)
	}
	// P7: sandbox hardening + MemoryMax (192M, the 5gpn-next mihomo
	// value; GOMEMLIMIT=128MiB above already caps the Go heap).
	for _, want := range []string{
		"ProtectHome=true",
		"PrivateTmp=true",
		"PrivateDevices=true",
		"MemoryMax=192M",
		"StartLimitBurst=5",
		"StartLimitIntervalSec=60",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("sing-box unit missing %q:\n%s", want, u)
		}
	}
	// The EROFS fix: the configured ConfigDir and LogDir must be
	// listed in ReadWritePaths, otherwise the bridge cannot write
	// its config or logs under ProtectSystem=full.
	if !strings.Contains(u, "ReadWritePaths=/opt/5gpn/etc/sing-box /var/log/5gpn") {
		t.Errorf("sing-box unit ReadWritePaths must list ConfigDir and LogDir:\n%s", u)
	}
	if !strings.Contains(u, "GOGC=50") || !strings.Contains(u, "GOMEMLIMIT=128MiB") {
		t.Errorf("sing-box unit should keep the mihomo unit's GC limits:\n%s", u)
	}
}

func TestSingBoxUnitCustomConfigDirUnderEtc(t *testing.T) {
	// A ConfigDir under /etc (the process package's configurable
	// default is /opt/5gpn/etc/sing-box, but an operator may move
	// it) must still be writable: the unit lists the actual
	// ConfigDir, not a hard-coded path.
	u := SingBoxUnit(SingBoxUnitConfig{
		Binary:    "/opt/5gpn/bin/sing-box",
		ConfigDir: "/etc/5gpn/sing-box",
		LogDir:    "/var/log/5gpn",
	})
	if !strings.Contains(u, "ReadWritePaths=/etc/5gpn/sing-box /var/log/5gpn") {
		t.Errorf("custom ConfigDir must appear in ReadWritePaths:\n%s", u)
	}
	if !strings.Contains(u, "ExecStart=/opt/5gpn/bin/sing-box run -c /etc/5gpn/sing-box/%i.json") {
		t.Errorf("ExecStart must use the custom ConfigDir:\n%s", u)
	}
}

func TestSingBoxUnitName(t *testing.T) {
	if got := SingBoxUnitName("tokyo"); got != "5gpn-singbox@tokyo.service" {
		t.Errorf("SingBoxUnitName = %q", got)
	}
}
