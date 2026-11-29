package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testManager builds a Manager pointed at a temporary directory tree.
func testManager(t *testing.T, fake *fakeSystemctl) (*Manager, string) {
	t.Helper()
	root := t.TempDir()
	cfg := Config{
		BaseDir:         filepath.Join(root, "5gpn"),
		SystemdDir:      filepath.Join(root, "systemd"),
		RenewalHooksDir: filepath.Join(root, "renewal-hooks"),
		DomainFile:      filepath.Join(root, "5gpn", "etc", ".domain"),
		CurrentExitFile: filepath.Join(root, "5gpn", "etc", "current-exit"),
		CacheSizeFile:   filepath.Join(root, "cache_size"),
	}.WithDefaults()
	// WithDefaults derived BinDir/ConfDir/WWWDir/TgBotEnvFile from BaseDir.
	return NewManager(cfg, fake), root
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestManagerInstallUnit(t *testing.T) {
	fake := newFakeSystemctl()
	m, root := testManager(t, fake)
	ctx := context.Background()
	if err := m.InstallUnit(ctx, UnitTgBot, TgBotUnit(m.Config())); err != nil {
		t.Fatal(err)
	}
	unit := readFile(t, filepath.Join(root, "systemd", UnitTgBot))
	if !strings.Contains(unit, "ExecStart=") {
		t.Fatalf("unit file missing ExecStart:\n%s", unit)
	}
	info, err := os.Stat(filepath.Join(root, "systemd", UnitTgBot))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("unit mode = %o, want 0644", info.Mode().Perm())
	}
	calls := fake.callList()
	if len(calls) != 1 || calls[0] != "daemon-reload" {
		t.Fatalf("calls = %v, want [daemon-reload]", calls)
	}
	if err := m.InstallUnit(ctx, "bad-name", "x"); err == nil {
		t.Fatalf("invalid unit name should be rejected")
	}
}

func TestManagerInstallTgBot(t *testing.T) {
	fake := newFakeSystemctl()
	fake.states[UnitTgBot] = "active"
	m, root := testManager(t, fake)
	ctx := context.Background()
	// Empty token skips installation entirely.
	if err := m.InstallTgBot(ctx, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "5gpn", "etc", "tgbot.env")); !os.IsNotExist(err) {
		t.Fatalf("empty token should skip tgbot install")
	}
	if err := m.InstallTgBot(ctx, "123456:ABC-def", "111, 222"); err != nil {
		t.Fatal(err)
	}
	env := readFile(t, filepath.Join(root, "5gpn", "etc", "tgbot.env"))
	if got := ReadEnvSetting([]byte(env), "TG_ADMIN_IDS"); got != "111,222" {
		t.Fatalf("admins = %q", got)
	}
	if _, err := os.Stat(filepath.Join(root, "systemd", UnitTgBot)); err != nil {
		t.Fatalf("tgbot unit not installed: %v", err)
	}
	for _, want := range []string{"daemon-reload", "enable " + UnitTgBot, "restart " + UnitTgBot} {
		found := false
		for _, c := range fake.callList() {
			if c == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing systemctl call %q in %v", want, fake.callList())
		}
	}
}

func TestManagerInstallTgBotInactiveFails(t *testing.T) {
	fake := newFakeSystemctl()
	fake.states[UnitTgBot] = "failed"
	m, _ := testManager(t, fake)
	err := m.InstallTgBot(context.Background(), "123456:ABC-def", "111")
	if err == nil || !strings.Contains(err.Error(), "not active") {
		t.Fatalf("inactive bot should fail, got %v", err)
	}
}

func TestManagerInstallIOSProfile(t *testing.T) {
	fake := newFakeSystemctl()
	fake.unitFiles["5gpn-ios-profile.service"] = true
	m, root := testManager(t, fake)
	legacy := filepath.Join(root, "systemd", "5gpn-ios-profile.service")
	if err := os.MkdirAll(filepath.Dir(legacy), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte("legacy"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.InstallIOSProfile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy 5gpn-ios-profile.service was not removed")
	}
	socket := readFile(t, filepath.Join(root, "systemd", UnitIOSSocket))
	if !strings.Contains(socket, "ListenStream=0.0.0.0:8111") {
		t.Fatalf("socket unit wrong:\n%s", socket)
	}
	service := readFile(t, filepath.Join(root, "systemd", UnitIOSService))
	if !strings.Contains(service, "Environment=WWW_DIR=") || !strings.Contains(service, "StandardInput=socket") {
		t.Fatalf("ios service unit wrong:\n%s", service)
	}
	if _, err := os.Stat(filepath.Join(root, "5gpn", "www")); err != nil {
		t.Fatalf("www dir not created: %v", err)
	}
	found := false
	for _, c := range fake.callList() {
		if c == "enable --now "+UnitIOSSocket {
			found = true
		}
	}
	if !found {
		t.Fatalf("socket not enabled --now in %v", fake.callList())
	}
}

func TestManagerSetupSchedules(t *testing.T) {
	fake := newFakeSystemctl()
	m, root := testManager(t, fake)
	if err := m.SetupSchedules(context.Background()); err != nil {
		t.Fatal(err)
	}
	timer := readFile(t, filepath.Join(root, "systemd", UnitUpdateRulesTimer))
	if !strings.Contains(timer, "OnCalendar=Sun *-*-* 03:00:00") {
		t.Fatalf("timer wrong:\n%s", timer)
	}
	if _, err := os.Stat(filepath.Join(root, "systemd", UnitUpdateRulesService)); err != nil {
		t.Fatalf("update service not installed: %v", err)
	}
	// U1: the deploy hook is a symlink to the Go binary, not a
	// script file — assert the link, not its (nonexistent in the
	// test tree) target's contents.
	hookPath := filepath.Join(root, "renewal-hooks", "deploy", "99-reload-mosdns.sh")
	target, err := os.Readlink(hookPath)
	if err != nil {
		t.Fatalf("M8 deploy hook not installed as a symlink: %v", err)
	}
	if target != "/opt/5gpn/bin/5gpn-go" {
		t.Fatalf("deploy hook target = %q, want the Go binary", target)
	}
	found := false
	for _, c := range fake.callList() {
		if c == "enable --now "+UnitCertbotTimer {
			found = true
		}
	}
	if !found {
		t.Fatalf("certbot.timer not enabled in %v", fake.callList())
	}
}

func TestManagerRestartServices(t *testing.T) {
	fake := newFakeSystemctl()
	fake.unitFiles[UnitTgBot] = true
	m, _ := testManager(t, fake)
	if err := m.RestartServices(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{"restart " + UnitGoRuntime, "restart " + UnitTgBot}
	calls := fake.callList()
	// list-unit-files calls interleave; check restart order among restarts.
	var restarts []string
	for _, c := range calls {
		if strings.HasPrefix(c, "restart ") {
			restarts = append(restarts, c)
		}
	}
	if len(restarts) != len(want) {
		t.Fatalf("restarts = %v, want %v", restarts, want)
	}
	for i := range want {
		if restarts[i] != want[i] {
			t.Fatalf("restarts = %v, want %v", restarts, want)
		}
	}
}

func TestManagerRestartServicesFailureNamesUnit(t *testing.T) {
	fake := newFakeSystemctl()
	fake.fail["restart "+UnitGoRuntime] = errFakeSystemctl
	m, _ := testManager(t, fake)
	err := m.RestartServices(context.Background())
	if err == nil || !strings.Contains(err.Error(), UnitGoRuntime) {
		t.Fatalf("failure should name the unit, got %v", err)
	}
}

func TestManagerRemoveLegacyUnits(t *testing.T) {
	fake := newFakeSystemctl()
	m, root := testManager(t, fake)
	for _, unit := range []string{"mosdns.service", "sniproxy.service"} {
		p := filepath.Join(root, "systemd", unit)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.RemoveLegacyUnits(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, unit := range []string{"mosdns.service", "sniproxy.service"} {
		if _, err := os.Stat(filepath.Join(root, "systemd", unit)); !os.IsNotExist(err) {
			t.Fatalf("legacy unit %s not removed", unit)
		}
	}
}

// TestManagerRefreshTgBot pins U5's upgrade form: the unit file is
// rewritten and an active Bot is restarted, but tgbot.env is never
// read or written; with no Bot unit installed it is a no-op.
func TestManagerRefreshTgBot(t *testing.T) {
	ctx := context.Background()

	t.Run("refreshes unit and restarts active bot without touching env", func(t *testing.T) {
		fake := newFakeSystemctl()
		fake.states[UnitTgBot] = "active"
		fake.unitFiles[UnitTgBot] = true
		m, root := testManager(t, fake)
		envPath := filepath.Join(root, "5gpn", "etc", "tgbot.env")
		if err := os.MkdirAll(filepath.Dir(envPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(envPath, []byte("TG_BOT_TOKEN=123456:SECRET\nTG_ADMIN_IDS=111\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		unitPath := filepath.Join(root, "systemd", UnitTgBot)
		if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unitPath, []byte("[Unit]\nDescription=stale bot\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := m.RefreshTgBot(ctx); err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, unitPath); !strings.Contains(got, "ExecStart=") || strings.Contains(got, "stale bot") {
			t.Fatalf("unit not refreshed:\n%s", got)
		}
		if got := readFile(t, envPath); got != "TG_BOT_TOKEN=123456:SECRET\nTG_ADMIN_IDS=111\n" {
			t.Fatalf("tgbot.env must not be touched by refresh: %q", got)
		}
		found := false
		for _, c := range fake.callList() {
			if c == "restart "+UnitTgBot {
				found = true
			}
		}
		if !found {
			t.Fatalf("active bot was not restarted; calls: %v", fake.callList())
		}
	})

	t.Run("no bot unit is a no-op", func(t *testing.T) {
		fake := newFakeSystemctl()
		m, _ := testManager(t, fake)
		if err := m.RefreshTgBot(ctx); err != nil {
			t.Fatal(err)
		}
		// The only call is the existence probe itself.
		for _, c := range fake.callList() {
			if c != "list-unit-files "+UnitTgBot {
				t.Fatalf("no-op refresh must not touch systemctl beyond the probe: %v", fake.callList())
			}
		}
	})

	t.Run("inactive bot is refreshed but not started", func(t *testing.T) {
		fake := newFakeSystemctl()
		fake.unitFiles[UnitTgBot] = true
		m, root := testManager(t, fake)
		unitPath := filepath.Join(root, "systemd", UnitTgBot)
		if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unitPath, []byte("[Unit]\nDescription=stale bot\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := m.RefreshTgBot(ctx); err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, unitPath); strings.Contains(got, "stale bot") {
			t.Fatalf("unit not refreshed:\n%s", got)
		}
		for _, c := range fake.callList() {
			if c == "restart "+UnitTgBot {
				t.Fatalf("inactive bot must not be restarted: %v", fake.callList())
			}
		}
	})
}
