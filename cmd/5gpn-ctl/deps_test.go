package main

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/install"
)

// TestProductionCLIWiring pins the M12 wiring in NewProductionCLI:
// the real internal/install Installer is installed (no-argument
// install / --upgrade no longer report "installer is not wired"),
// and the manager it opens has the SingBoxEngine + BridgeProber
// wired (ExitUp fails on the missing sing-box binary in the
// sandbox, never with ErrEngineNotWired).
func TestProductionCLIWiring(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf")
	t.Setenv("PGW_GO_CONFIG", filepath.Join(confDir, "5gpn-go.json"))
	t.Setenv("PGW_LEGACY_CONF", confDir)
	t.Setenv("PGW_LEGACY_EXITS", filepath.Join(dir, "exits"))
	t.Setenv("PGW_LEGACY_RULES", filepath.Join(dir, "rules.conf"))
	t.Setenv("PGW_LEGACY_WG", filepath.Join(dir, "wg"))
	t.Setenv("PGW_EXITS_DIR", filepath.Join(dir, "exits-live"))
	t.Setenv("PGW_CTL_ALLOW_NON_ROOT", "1")

	cli, err := NewProductionCLI()
	if err != nil {
		t.Fatalf("NewProductionCLI: %v", err)
	}
	if cli.Installer == nil {
		t.Fatal("production CLI must wire an installer")
	}
	if _, ok := cli.Installer.(*install.Installer); !ok {
		t.Fatalf("installer = %T, want *install.Installer", cli.Installer)
	}
	if cli.Dataplane == nil {
		t.Fatal("production CLI must wire a dataplane manager")
	}

	mgr, err := cli.OpenManager()
	if err != nil {
		t.Fatalf("OpenManager: %v", err)
	}
	// The production manager writes exits to the temp live dir
	// (PGW_EXITS_DIR above), never the real /var/lib/5gpn/exits,
	// so a non-root runner can add and remove node1 here.
	// Clear any leftover node1 first, and remove it again when
	// the test ends (best-effort; the exit is never referenced
	// by rules and its bridge never started).
	_ = mgr.ExitStore().DeleteExit(context.Background(), "node1")
	defer func() { _ = mgr.ExitStore().DeleteExit(context.Background(), "node1") }()
	// The production manager wires the add-time bridge verifier
	// (fix10), which needs a real sing-box binary; the sandbox
	// has none, so the add below would fail on verification.
	// Disable it here: this test is about the engine wiring,
	// not the verifier (covered by manage's AddBridgeVerifier
	// tests).
	mgr.SetAddVerifier(nil)
	if _, err := mgr.AddExitURI("node1", ssURI); err != nil {
		t.Fatalf("AddExitURI: %v", err)
	}
	err = mgr.ExitUp(context.Background(), "node1")
	if err == nil {
		t.Fatal("ExitUp without a sing-box binary should fail")
	}
	if errors.Is(err, egress.ErrEngineNotWired) {
		t.Errorf("ExitUp = %v: SingBoxEngine is not wired on the production manager", err)
	}
	// check-exits still answers (BridgeProber falls back to the
	// direct endpoint probe while no bridge is registered).
	if _, err := mgr.CheckExit(context.Background(), "node1"); err != nil {
		t.Fatalf("CheckExit: %v", err)
	}
}

// TestProductionCLIWiresRulesApplyAndDNSUpdater pins the D16/D21
// wiring: opening the manager wires Store.Apply (Regen refreshes the
// manager's decision table in-process), and the rules store carries
// the --offline DNS updater ProxyDomain runs as its tail step.
func TestProductionCLIWiresRulesApplyAndDNSUpdater(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf")
	t.Setenv("PGW_GO_CONFIG", filepath.Join(confDir, "5gpn-go.json"))
	t.Setenv("PGW_LEGACY_CONF", confDir)
	t.Setenv("PGW_LEGACY_EXITS", filepath.Join(dir, "exits"))
	t.Setenv("PGW_LEGACY_RULES", filepath.Join(dir, "rules.conf"))
	t.Setenv("PGW_LEGACY_WG", filepath.Join(dir, "wg"))
	t.Setenv("PGW_EXITS_DIR", filepath.Join(dir, "exits-live"))
	t.Setenv("PGW_CTL_ALLOW_NON_ROOT", "1")

	cli, err := NewProductionCLI()
	if err != nil {
		t.Fatalf("NewProductionCLI: %v", err)
	}
	store := cli.RulesStore()
	if store.DNSUpdater == nil {
		t.Fatal("rules store must carry the --offline DNS updater (D16)")
	}
	if _, err := cli.OpenManager(); err != nil {
		t.Fatalf("OpenManager: %v", err)
	}
	if store.Apply == nil {
		t.Fatal("rules store must carry the manager table refresh (D21)")
	}
}
