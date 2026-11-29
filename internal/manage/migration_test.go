package manage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/monitor"
)

// legacyTree lays out a minimal pre-1.3.0 text config in dir and
// returns the manage.Paths that Open it. rules ends with a FINAL
// line consistent with current-exit, so the migration diff passes.
func legacyTree(t *testing.T, rules, policyMap, currentExit, publicIP string) (Paths, string) {
	t.Helper()
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf")
	mosdnsDir := filepath.Join(dir, "mosdns")
	for _, d := range []string{confDir, mosdnsDir, filepath.Join(dir, "exits"), filepath.Join(dir, "wg")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if rules != "" {
		if err := os.WriteFile(filepath.Join(dir, "rules.conf"), []byte(rules), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if policyMap != "" {
		if err := os.WriteFile(filepath.Join(dir, "policy-map.conf"), []byte(policyMap), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if currentExit != "" {
		if err := os.WriteFile(filepath.Join(confDir, "current-exit"), []byte(currentExit+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if publicIP != "" {
		if err := os.WriteFile(filepath.Join(mosdnsDir, ".public_ip"), []byte(publicIP+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	paths := Paths{
		Config: filepath.Join(confDir, "5gpn-go.json"),
		Legacy: migrate.Paths{
			ConfDir:      confDir,
			ExitsDir:     filepath.Join(dir, "exits"),
			Rules:        filepath.Join(dir, "rules.conf"),
			WireGuardDir: filepath.Join(dir, "wg"),
			MosDNSDir:    mosdnsDir,
		},
	}
	return paths, dir
}

func readCurrentExitFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}

func TestOpenMigratesLegacyTextConfig(t *testing.T) {
	rules := "DOMAIN-SUFFIX,example.com,direct\nDOMAIN-SUFFIX,ai.example,AI\nDOMAIN,blocked.example,block\nFINAL,direct\n"
	paths, dir := legacyTree(t, rules, "AI=direct\n", "smart", "177.0.143.27")
	m, err := Open(paths)
	if err != nil {
		t.Fatalf("Open = %v", err)
	}
	// The JSON now carries the migrated rules + policy map.
	cfg, err := config.Load(paths.Config)
	if err != nil {
		t.Fatalf("Load migrated config: %v", err)
	}
	if len(cfg.Rules) != 4 {
		t.Fatalf("migrated rules = %d, want 4: %v", len(cfg.Rules), cfg.Rules)
	}
	if cfg.Policy["AI"] != "DIRECT" {
		t.Fatalf("migrated policy AI = %q, want DIRECT", cfg.Policy["AI"])
	}
	// The legacy public-IP gateway IP was migrated once.
	if cfg.DNS.GatewayIP != "172.22.0.1" {
		t.Fatalf("migrated gateway_ip = %q, want 172.22.0.1", cfg.DNS.GatewayIP)
	}
	// The removed "smart" mode migrates to a local default exit.
	if cfg.DefaultExit != "local" {
		t.Fatalf("migrated default_exit = %q, want local", cfg.DefaultExit)
	}
	if cfg.Final != "DIRECT" {
		t.Fatalf("migrated final = %q, want DIRECT", cfg.Final)
	}
	if got := readCurrentExitFile(t, filepath.Join(dir, "conf", "current-exit")); got != "local" {
		t.Fatalf("migrated current-exit = %q, want local", got)
	}
	// The text files were backed up (.bak) and left in place.
	for _, name := range []string{"rules.conf", "policy-map.conf"} {
		bak, err := os.ReadFile(filepath.Join(dir, name+".bak"))
		if err != nil {
			t.Fatalf("read %s.bak: %v", name, err)
		}
		orig, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if string(bak) != string(orig) {
			t.Fatalf("%s.bak differs from %s", name, name)
		}
	}
	// The migration is recorded, and a second Open is a no-op.
	notes := m.MigrationNotes()
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "gateway_ip 177.0.143.27 -> 172.22.0.1") {
		t.Fatalf("migration notes missing gateway_ip entry: %v", notes)
	}
	m2, err := Open(paths)
	if err != nil {
		t.Fatalf("second Open = %v", err)
	}
	if len(m2.MigrationNotes()) != 0 {
		t.Fatalf("second Open notes = %v, want none (migration is one-time)", m2.MigrationNotes())
	}
}

func TestOpenRefusesMismatchedMigration(t *testing.T) {
	// rules.conf FINAL names an exit while current-exit is smart:
	// the file engine would fall back to that exit, the migrated
	// JSON engine to direct. The migration must refuse rather
	// than silently change decisions.
	rules := "DOMAIN-SUFFIX,example.com,direct\nFINAL,node1\n"
	paths, dir := legacyTree(t, rules, "", "smart", "")
	if _, err := Open(paths); err == nil {
		t.Fatal("Open with a FINAL/current-exit mismatch must refuse startup")
	} else if !strings.Contains(err.Error(), "decides differently") {
		t.Fatalf("unexpected refusal: %v", err)
	}
	// Refusal leaves the JSON unwritten and the text files intact.
	if _, err := os.Stat(paths.Config); !os.IsNotExist(err) {
		t.Fatalf("refused migration must not write %s", paths.Config)
	}
	orig, err := os.ReadFile(filepath.Join(dir, "rules.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if string(orig) != rules {
		t.Fatalf("rules.conf changed by refused migration: %q", orig)
	}
}

func TestOpenMigratesGatewayIPInExistingJSON(t *testing.T) {
	paths, _ := legacyTree(t, "", "", "", "")
	// Write a deployed 1.2.0 JSON by hand (no legacy migration).
	cfg := config.Default()
	cfg.DNS.GatewayIP = "177.0.143.27"
	if err := os.MkdirAll(filepath.Dir(paths.Config), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Save(paths.Config); err != nil {
		t.Fatal(err)
	}
	m, err := Open(paths)
	if err != nil {
		t.Fatalf("Open = %v", err)
	}
	got, err := config.Load(paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if got.DNS.GatewayIP != "172.22.0.1" {
		t.Fatalf("gateway_ip = %q, want 172.22.0.1", got.DNS.GatewayIP)
	}
	if len(m.MigrationNotes()) == 0 {
		t.Fatal("gateway_ip migration must be recorded in MigrationNotes")
	}
	// An operator-set value other than the legacy one is untouched.
	cfg.DNS.GatewayIP = "172.22.0.9"
	if err := cfg.Save(paths.Config); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(paths); err != nil {
		t.Fatalf("Open = %v", err)
	}
	got, err = config.Load(paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if got.DNS.GatewayIP != "172.22.0.9" {
		t.Fatalf("operator gateway_ip overwritten: %q", got.DNS.GatewayIP)
	}
}

func TestSetMonitorAlertsPersistsWithoutMonitor(t *testing.T) {
	m, _ := newTestManager(t)
	// The Bot process has no monitor: the edit must still succeed
	// and land in the config file.
	disabled := false
	if err := m.SetMonitorAlerts(5, 45, &disabled); err != nil {
		t.Fatalf("SetMonitorAlerts without monitor = %v", err)
	}
	after, cooldown, dis := m.MonitorSettings()
	if after != 5 || cooldown != 45 || dis {
		t.Fatalf("MonitorSettings = (%d, %d, %v), want (5, 45, false)", after, cooldown, dis)
	}
	// A fresh manager over the same file sees the persisted values.
	paths := Paths{Config: m.paths.Config, Legacy: m.paths.Legacy}
	m2, err := Open(paths)
	if err != nil {
		t.Fatalf("re-Open = %v", err)
	}
	after, cooldown, dis = m2.MonitorSettings()
	if after != 5 || cooldown != 45 || dis {
		t.Fatalf("re-opened MonitorSettings = (%d, %d, %v), want (5, 45, false)", after, cooldown, dis)
	}
}

func TestSetMonitorAlertsAppliesLiveAndPersists(t *testing.T) {
	m, _ := newTestManager(t)
	mon := monitor.New()
	m.SetMonitor(mon)
	disabled := true
	if err := m.SetMonitorAlerts(7, 10, &disabled); err != nil {
		t.Fatalf("SetMonitorAlerts = %v", err)
	}
	after, cooldown := mon.AlertPolicy()
	if after != 7 || cooldown != 10*time.Minute || !mon.Disabled {
		t.Fatalf("live monitor = (%d, %v, disabled=%v), want (7, 10m, true)", after, cooldown, mon.Disabled)
	}
	// Zero values leave that item unchanged, in memory and on disk.
	if err := m.SetMonitorAlerts(0, 0, nil); err != nil {
		t.Fatalf("SetMonitorAlerts(0,0,nil) = %v", err)
	}
	after, cooldown = mon.AlertPolicy()
	if after != 7 || cooldown != 10*time.Minute {
		t.Fatalf("zero edit changed live monitor to (%d, %v)", after, cooldown)
	}
	cfg, err := config.Load(m.paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Monitor.AlertAfter != 7 || cfg.Monitor.CooldownMin != 10 || !cfg.Monitor.AlertsDisabled {
		t.Fatalf("persisted monitor = %+v", cfg.Monitor)
	}
}

func TestReloadAppliesPersistedMonitorSettings(t *testing.T) {
	// The Bot -> gateway loop: the Bot process persists settings
	// into the shared config file; the gateway picks them up on
	// SIGHUP reload (Reload) with no restart.
	m, _ := newTestManager(t)
	mon := monitor.New()
	m.SetMonitor(mon)
	if after, _ := mon.AlertPolicy(); after != monitor.DefaultAlertAfter {
		t.Fatalf("initial alertAfter = %d, want default %d", after, monitor.DefaultAlertAfter)
	}
	// Simulate the Bot process: a second manager over the same
	// file persists new settings (no monitor in that process).
	botPaths := Paths{Config: m.paths.Config, Legacy: m.paths.Legacy}
	bot, err := Open(botPaths)
	if err != nil {
		t.Fatalf("bot Open = %v", err)
	}
	disabled := false
	if err := bot.SetMonitorAlerts(9, 120, &disabled); err != nil {
		t.Fatalf("bot SetMonitorAlerts = %v", err)
	}
	// The gateway's live monitor is still on the old values until
	// the reload.
	if after, _ := mon.AlertPolicy(); after != monitor.DefaultAlertAfter {
		t.Fatalf("monitor changed before reload: alertAfter = %d", after)
	}
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload = %v", err)
	}
	after, cooldown := mon.AlertPolicy()
	if after != 9 || cooldown != 120*time.Minute || mon.Disabled {
		t.Fatalf("after reload monitor = (%d, %v, disabled=%v), want (9, 120m, false)", after, cooldown, mon.Disabled)
	}
}

func TestSetMonitorInheritsPersistedSettings(t *testing.T) {
	m, _ := newTestManager(t)
	// Persist first (no monitor yet), then attach: the monitor
	// must start with the persisted policy, not the defaults.
	if err := m.SetMonitorAlerts(4, 20, nil); err != nil {
		t.Fatalf("SetMonitorAlerts = %v", err)
	}
	mon := monitor.New()
	m.SetMonitor(mon)
	after, cooldown := mon.AlertPolicy()
	if after != 4 || cooldown != 20*time.Minute {
		t.Fatalf("attached monitor = (%d, %v), want (4, 20m)", after, cooldown)
	}
}
