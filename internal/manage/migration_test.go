package manage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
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
	paths, dir := legacyTree(t, rules, "AI=direct\n", "smart", "203.0.113.27")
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
	// The legacy public IP now lands directly in
	// public_gateway_ip (1.3.0 semantics): GatewayIP stays the
	// in-network address, and there is no gateway_ip rewrite
	// note to record — the public IP was never put in
	// GatewayIP, so MigrateGatewayIP has nothing to rewrite.
	if cfg.DNS.GatewayIP != "172.22.0.1" {
		t.Fatalf("migrated gateway_ip = %q, want 172.22.0.1", cfg.DNS.GatewayIP)
	}
	if cfg.DNS.PublicGatewayIP != "203.0.113.27" {
		t.Fatalf("migrated public_gateway_ip = %q, want 203.0.113.27", cfg.DNS.PublicGatewayIP)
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
	// (No gateway_ip rewrite note: the public IP landed
	// directly in public_gateway_ip, so MigrateGatewayIP had
	// nothing to rewrite.)
	notes := m.MigrationNotes()
	if !strings.Contains(strings.Join(notes, "\n"), "migrated legacy text config to ") {
		t.Fatalf("migration notes missing legacy migration entry: %v", notes)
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
	cfg.DNS.GatewayIP = "203.0.113.27"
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
