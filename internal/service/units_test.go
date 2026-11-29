package service

import (
	"strings"
	"testing"
)

func TestTgBotUnit(t *testing.T) {
	unit := TgBotUnit(Config{})
	for _, want := range []string{
		"Description=Proxy Gateway Telegram control bot",
		"After=network-online.target",
		"EnvironmentFile=/opt/5gpn/etc/tgbot.env",
		"ExecStart=/opt/5gpn/bin/5gpn-go run-bot",
		"Environment=PGW_GO_CONFIG=/opt/5gpn/etc/5gpn-go.json",
		"Restart=on-failure",
		"RestartSec=5",
		"User=root",
		"UMask=0077",
		"LimitCORE=0",
		"WantedBy=multi-user.target",
		// P7: sandbox hardening (same set as the gateway unit,
		// minus /etc/mosdns which only the gateway writes).
		// /etc/5gpn is required: the Bot writes the policy map
		// (/etc/5gpn/policy-map.conf) and rules there; exits
		// moved to /var/lib/5gpn/exits in fix10, which is
		// already in this list. Without /etc/5gpn,
		// ProtectSystem=full turns those writes into EROFS.
		"NoNewPrivileges=true",
		"ProtectSystem=full",
		"ProtectHome=true",
		"PrivateTmp=true",
		"PrivateDevices=true",
		"ReadWritePaths=/opt/5gpn /etc/5gpn /var/lib/5gpn /var/log/5gpn",
		"StartLimitBurst=5",
		"StartLimitIntervalSec=60",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("tgbot unit missing %q:\n%s", want, unit)
		}
	}
	if strings.Contains(unit, "tgbot.py") || strings.Contains(unit, "python") {
		t.Fatalf("tgbot unit must not reference the Python bot:\n%s", unit)
	}
}

func TestIOSProfileUnitsGolden(t *testing.T) {
	wantSocket := `[Unit]
Description=Proxy Gateway iOS profile HTTP socket

[Socket]
ListenStream=0.0.0.0:8111
Accept=yes

[Install]
WantedBy=sockets.target
`
	if got := IOSProfileSocketUnit(Config{}); got != wantSocket {
		t.Fatalf("ios socket unit differs from services.sh original:\n--- got ---\n%s\n--- want ---\n%s", got, wantSocket)
	}
	unit := IOSProfileServiceUnit(Config{})
	for _, want := range []string{
		"Description=Proxy Gateway iOS profile responder (per-connection)",
		"ExecStart=/opt/5gpn/bin/5gpn-go run-ios-profile",
		"Environment=WWW_DIR=/opt/5gpn/www",
		"StandardInput=socket",
		"StandardOutput=socket",
		"StandardError=journal",
		"User=root",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("ios @.service unit missing %q:\n%s", want, unit)
		}
	}
	if strings.Contains(unit, "ios-http.py") || strings.Contains(unit, "python") {
		t.Fatalf("ios unit must not reference ios-http.py:\n%s", unit)
	}
	// A custom port is honoured.
	if got := IOSProfileSocketUnit(Config{IOSProfilePort: 9999}); !strings.Contains(got, "ListenStream=0.0.0.0:9999") {
		t.Fatalf("custom ios port not rendered:\n%s", got)
	}
}

func TestUpdateRulesTimerGolden(t *testing.T) {
	wantTimer := `[Unit]
Description=Weekly gateway rules update

[Timer]
OnCalendar=Sun *-*-* 03:00:00
Persistent=true

[Install]
WantedBy=timers.target
`
	if got := UpdateRulesTimerUnit(); got != wantTimer {
		t.Fatalf("update timer differs from services.sh original:\n--- got ---\n%s\n--- want ---\n%s", got, wantTimer)
	}
	wantService := `[Unit]
Description=Update gateway rules (Loyalsoldier rule sets)

[Service]
Type=oneshot
ExecStart=/opt/5gpn/bin/5gpn-ctl --update-rules
`
	if got := UpdateRulesServiceUnit(Config{}); got != wantService {
		t.Fatalf("update service differs from services.sh original:\n--- got ---\n%s\n--- want ---\n%s", got, wantService)
	}
}

func TestGoRuntimeUnitUnchanged(t *testing.T) {
	// The pre-existing Unit() is the 5gpn-go unit from
	// scripts/install-go-runtime.sh; M9b must not change it.
	unit := Unit("/opt/5gpn/bin/5gpn-go", "/opt/5gpn/etc/5gpn-go.json", "/var/lib/5gpn/tgbot-go.offset", "root")
	for _, want := range []string{
		"ExecStart=/opt/5gpn/bin/5gpn-go run",
		"Environment=PGW_GO_CONFIG=/opt/5gpn/etc/5gpn-go.json",
		"Environment=PGW_GO_OFFSET=/var/lib/5gpn/tgbot-go.offset",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("5gpn-go unit missing %q", want)
		}
	}
}
