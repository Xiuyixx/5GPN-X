package install

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/service"
)

// TestUpgradeCodeRewritesWeeklyTimerB5 pins B5: the 1.3.0 upgrade ran
// UpgradeCode, which only called installUnits and never
// SetupSchedules, so the weekly timer's service kept pointing at
// the M14-deleted /usr/local/bin/update-mosdns-rules.sh and the
// Sunday 03:00 rules update failed with 203/EXEC. Only a later
// installer re-run (which calls SetupSchedules) rewrote it.
//
// The test seeds the stale service exactly as the 1.3.0 upgrade left
// it, runs the upgrade path, and asserts the service is rewritten to
// the live `5gpn-ctl --update-rules` command and the timer keeps its
// OnCalendar + Persistent schedule.
func TestUpgradeCodeRewritesWeeklyTimerB5(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins
	ctx := context.Background()

	// UpgradeCode's dns-preflight needs the stored upstreams.
	writeFile(t, filepath.Join(ins.Paths.MosdnsDir, ".remote_dns"), "1.1.1.1\n")
	writeFile(t, filepath.Join(ins.Paths.MosdnsDir, ".local_dns"), "101.226.4.6\n")
	// NewUpgradeTransaction snapshots under BaseDir; make sure it exists.
	if err := os.MkdirAll(ins.Paths.BaseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// The stale pre-1.3.0 timer service, as left by the 1.3.0 upgrade.
	stale := `[Unit]
Description=Update gateway rules

[Service]
Type=oneshot
ExecStart=/usr/local/bin/update-mosdns-rules.sh
`
	writeFile(t, filepath.Join(ins.Paths.SystemdDir, service.UnitUpdateRulesService), stale)

	if err := ins.UpgradeCode(ctx); err != nil {
		t.Fatalf("UpgradeCode: %v", err)
	}

	svc, err := os.ReadFile(filepath.Join(ins.Paths.SystemdDir, service.UnitUpdateRulesService))
	if err != nil {
		t.Fatalf("weekly update service missing after upgrade: %v", err)
	}
	if strings.Contains(string(svc), "update-mosdns-rules.sh") {
		t.Fatalf("weekly update service still points at the deleted script:\n%s", svc)
	}
	if !strings.Contains(string(svc), "ExecStart=/opt/5gpn/bin/5gpn-ctl --update-rules") {
		t.Fatalf("weekly update service ExecStart wrong:\n%s", svc)
	}
	timer, err := os.ReadFile(filepath.Join(ins.Paths.SystemdDir, service.UnitUpdateRulesTimer))
	if err != nil {
		t.Fatalf("weekly update timer missing after upgrade: %v", err)
	}
	if !strings.Contains(string(timer), "OnCalendar=Sun *-*-* 03:00:00") {
		t.Fatalf("weekly timer lost its schedule:\n%s", timer)
	}
	if !strings.Contains(string(timer), "Persistent=true") {
		t.Fatalf("weekly timer lost Persistent=true:\n%s", timer)
	}
	// The timer must be enabled, like the fresh-install path does.
	found := false
	for _, c := range fx.ctl.calls {
		if c == "enable:"+service.UnitUpdateRulesTimer {
			found = true
		}
	}
	if !found {
		t.Fatalf("weekly timer was not enabled during upgrade; systemctl calls: %v", fx.ctl.calls)
	}
}

// TestUpgradeCodeAlignsWithFreshInstall pins U5: the upgrade must
// run the fresh-install steps it used to skip — dependencies,
// legacy-unit removal, firewall + tuning, the iOS profile, and the
// Bot unit refresh (without touching tgbot.env).
func TestUpgradeCodeAlignsWithFreshInstall(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins
	ctx := context.Background()

	writeFile(t, filepath.Join(ins.Paths.MosdnsDir, ".remote_dns"), "1.1.1.1\n")
	writeFile(t, filepath.Join(ins.Paths.MosdnsDir, ".local_dns"), "101.226.4.6\n")
	if err := os.MkdirAll(ins.Paths.BaseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Generic service names are not proof of ownership.
	writeFile(t, filepath.Join(ins.Paths.SystemdDir, "5gpn-exit.service"), "[Unit]\n")
	writeFile(t, filepath.Join(ins.Paths.ConfDir(), "sing-box", "old.json"), "legacy")
	writeFile(t, filepath.Join(ins.mihomoConfigDir(), "tokyo.yaml"), "{}")
	fx.ctl.active["5gpn-singbox@old.service"] = true
	fx.ctl.active[MihomoUnitName("tokyo")] = true
	writeFile(t, filepath.Join(ins.Paths.SystemdDir, "mosdns.service"), "[Unit]\nDescription=legacy mosdns\n")
	// A stale Bot unit + env: the unit must be refreshed, the
	// env file must be byte-identical afterwards.
	writeFile(t, filepath.Join(ins.Paths.SystemdDir, service.UnitTgBot), "[Unit]\nDescription=stale bot\n")
	fx.ctl.active[service.UnitTgBot] = true
	envPath := filepath.Join(ins.Paths.ConfDir(), "tgbot.env")
	writeFile(t, envPath, "TG_BOT_TOKEN=123456:SECRET\nTG_ADMIN_IDS=111\n")
	// A stale THP unit from the /bin/sh -c era.
	writeFile(t, filepath.Join(ins.Paths.SystemdDir, "disable-transparent-huge-pages.service"),
		"[Service]\nExecStart=/bin/sh -c 'echo never > /sys/kernel/mm/transparent_hugepage/enabled'\n")

	if err := ins.UpgradeCode(ctx); err != nil {
		t.Fatalf("UpgradeCode: %v", err)
	}

	// Dependencies ran (packages seam) before the code deploy.
	if eventIndex(*fx.events, "packages:") < 0 {
		t.Fatalf("StageDependencies did not run during upgrade; events: %v", *fx.events)
	}
	if _, err := os.Stat(filepath.Join(ins.Paths.SystemdDir, "mosdns.service")); err != nil || fx.ctl.saw("disable", "mosdns.service") {
		t.Fatal("unowned mosdns.service modified")
	}
	if !fx.ctl.saw("disable", "5gpn-exit.service") {
		t.Fatal("gateway legacy service not retired")
	}
	if !fx.ctl.saw("restart", MihomoUnitName("tokyo")) || !fx.ctl.saw("stop", "5gpn-singbox@old.service") || fx.ctl.saw("restart", "5gpn-singbox@old.service") {
		t.Fatalf("upgrade bridge lifecycle: %v", fx.ctl.calls)
	}
	if got := readFile(t, filepath.Join(ins.Paths.ConfDir(), "sing-box", "old.json")); got != "legacy" {
		t.Fatal("legacy config changed")
	}
	if got := readFile(t, filepath.Join(ins.Paths.SystemdDir, UnitMihomoTemplate)); !strings.Contains(got, "/mihomo/%i.yaml") {
		t.Fatal("Mihomo template missing")
	}
	// Firewall + tuning applied: sysctl + pgw-exit nft + THP unit
	// rewritten to the Go binary.
	if _, err := os.Stat(ins.Host.Config.SysctlFile); err != nil {
		t.Errorf("sysctl file missing after upgrade: %v", err)
	}
	if _, err := os.Stat(ins.Host.Config.ExitNFTFile); err != nil {
		t.Errorf("pgw-exit.nft missing after upgrade: %v", err)
	}
	thp, err := os.ReadFile(filepath.Join(ins.Paths.SystemdDir, "disable-transparent-huge-pages.service"))
	if err != nil {
		t.Fatalf("THP unit missing after upgrade: %v", err)
	}
	if !strings.Contains(string(thp), "disable-thp") || strings.Contains(string(thp), "/bin/sh") {
		t.Errorf("THP unit not rewritten to the Go binary:\n%s", thp)
	}
	// iOS profile socket installed and enabled.
	if _, err := os.Stat(filepath.Join(ins.Paths.SystemdDir, "5gpn-ios-profile.socket")); err != nil {
		t.Errorf("iOS socket missing after upgrade: %v", err)
	}
	if !fx.ctl.saw("enable", "5gpn-ios-profile.socket") {
		t.Errorf("iOS socket was not enabled; calls: %v", fx.ctl.calls)
	}
	// Bot unit refreshed, env untouched, active Bot restarted.
	botUnit, err := os.ReadFile(filepath.Join(ins.Paths.SystemdDir, service.UnitTgBot))
	if err != nil {
		t.Fatalf("tgbot unit missing after upgrade: %v", err)
	}
	if strings.Contains(string(botUnit), "stale bot") {
		t.Errorf("tgbot unit not refreshed:\n%s", botUnit)
	}
	if got, _ := os.ReadFile(envPath); string(got) != "TG_BOT_TOKEN=123456:SECRET\nTG_ADMIN_IDS=111\n" {
		t.Errorf("tgbot.env must not be touched by the upgrade: %q", got)
	}
	if !fx.ctl.saw("restart", service.UnitTgBot) {
		t.Errorf("active tgbot was not restarted; calls: %v", fx.ctl.calls)
	}
}

// TestCheckUpgradePrereqsAcceptsGoConfig pins U7: a fresh Go
// install (domain + 5gpn-go.json, no mosdns legacy tree at all)
// must pass the upgrade preflight, while the mosdns state files
// stay accepted as a fallback for pre-Go hosts.
func TestCheckUpgradePrereqsAcceptsGoConfig(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins

	// Go-only install: no /etc/mosdns tree at all.
	writeFile(t, filepath.Join(ins.Paths.ConfDir(), ".domain"), "dns.example.com\n")
	writeFile(t, ins.runtimeConfigPath(), "{}\n")
	if err := ins.CheckUpgradePrereqs(); err != nil {
		t.Errorf("Go-only install must pass the preflight: %v", err)
	}

	// Legacy fallback: no Go config, but the old DNS state files.
	if err := os.Remove(ins.runtimeConfigPath()); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(ins.Paths.MosdnsDir, ".remote_dns"), "1.1.1.1\n")
	if err := ins.CheckUpgradePrereqs(); err != nil {
		t.Errorf("legacy DNS state must still pass the preflight: %v", err)
	}

	// Domain only, nothing else: still refused.
	if err := os.RemoveAll(ins.Paths.MosdnsDir); err != nil {
		t.Fatal(err)
	}
	if err := ins.CheckUpgradePrereqs(); err == nil {
		t.Error("domain-only install must fail the preflight")
	}
}
func TestUpgradeRollbackQUICProxy(t *testing.T) {
	for _, tc := range []struct {
		file, runtime string
		reject        bool
	}{
		{"enabled", "active", false}, {"enabled", "inactive", false},
		{"disabled", "active", false}, {"disabled", "inactive", false},
		{"static", "active", false}, {"masked", "inactive", false},
		{"masked", "active", true}, {"enabled-runtime", "inactive", true},
		{"query-error", "active", true}, {"unknown", "active", true}, {"enabled", "unknown", true},
	} {
		t.Run(tc.file+"/"+tc.runtime, func(t *testing.T) {
			fx := testInstaller(t)
			ins := fx.ins
			if err := os.MkdirAll(ins.Paths.BaseDir, 0755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(ins.Paths.MosdnsDir, ".remote_dns"), "1.1.1.1\n")
			writeFile(t, filepath.Join(ins.Paths.MosdnsDir, ".local_dns"), "101.226.4.6\n")
			writeFile(t, filepath.Join(ins.Paths.SystemdDir, UnitQUICProxy), "[Unit]\n")
			fx.ctl.active[UnitQUICProxy] = tc.runtime == "active"
			run := ins.RunCmd
			ins.RunCmd = func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "systemctl" && len(args) > 1 && args[0] == "show" && args[len(args)-1] == UnitQUICProxy {
					if tc.file == "query-error" {
						return "", errors.New("query failed")
					}
					return "ActiveState=" + tc.runtime + "\nUnitFileState=" + tc.file + "\nLoadState=loaded\n", nil
				}
				return run(ctx, name, args...)
			}
			ins.HealthTimeout = 1
			ins.HealthCheck = func(context.Context) error { return errors.New("injected unhealthy") }
			err := ins.UpgradeCode(context.Background())
			wantErr := "injected unhealthy"
			if tc.reject {
				wantErr = UnitQUICProxy
			}
			if err == nil || !strings.Contains(err.Error(), wantErr) || strings.Contains(err.Error(), "rollback failed") {
				t.Fatalf("unexpected upgrade result: %v", err)
			}
			enabled := tc.file == "enabled" && !tc.reject
			active := tc.runtime == "active" && !tc.reject
			for op, want := range map[string]bool{"disable": enabled, "enable": enabled, "stop": active, "restart": active} {
				if fx.ctl.saw(op, UnitQUICProxy) != want {
					t.Errorf("want %s=%v, calls: %v", op, want, fx.ctl.calls)
				}
			}
		})
	}
}

func TestUpgradeRestoresLegacyBridgeOnFailure(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins
	writeFile(t, filepath.Join(ins.Paths.MosdnsDir, ".remote_dns"), "1.1.1.1\n")
	writeFile(t, filepath.Join(ins.Paths.MosdnsDir, ".local_dns"), "101.226.4.6\n")
	old := filepath.Join(ins.Paths.ConfDir(), "sing-box", "old.json")
	writeFile(t, old, "original")
	const unit = "5gpn-singbox@old.service"
	fx.ctl.active[unit] = true
	ins.HealthTimeout = 1
	ins.HealthCheck = func(context.Context) error { return errors.New("unhealthy") }
	if err := ins.UpgradeCode(context.Background()); err == nil || !strings.Contains(err.Error(), "unhealthy") {
		t.Fatalf("upgrade result: %v", err)
	}
	if !fx.ctl.saw("stop", unit) || !fx.ctl.saw("restart", unit) || readFile(t, old) != "original" {
		t.Fatalf("legacy bridge not restored: %v", fx.ctl.calls)
	}
	for _, path := range []string{filepath.Join(ins.Paths.SystemdDir, UnitMihomoTemplate), filepath.Join(ins.Paths.BinDir(), "mihomo")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("unexpected rollback artifact %s", path)
		}
	}
}
