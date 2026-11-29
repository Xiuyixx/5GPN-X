package process

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
)

func TestBridgeConfig(t *testing.T) {
	mapped := outbounds.Mapped{Outbound: outbounds.Direct("myexit")}
	raw, err := BridgeConfig([]outbounds.Mapped{mapped}, "myexit", 7891)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	inbounds, ok := cfg["inbounds"].([]any)
	if !ok || len(inbounds) != 1 {
		t.Fatalf("bridge config should have exactly one inbound, got %v", cfg["inbounds"])
	}
	inb := inbounds[0].(map[string]any)
	if inb["type"] != "socks" || inb["listen"] != "127.0.0.1" || inb["listen_port"] != float64(7891) {
		t.Fatalf("socks inbound = %v", inb)
	}
	// Route (ii): no TUN inbound, no sniff rule anywhere.
	rawStr := string(raw)
	if strings.Contains(rawStr, "tun") || strings.Contains(rawStr, "sniff") {
		t.Fatalf("bridge config must not contain TUN/sniff, got %s", rawStr)
	}
	route := cfg["route"].(map[string]any)
	if route["final"] != "myexit" {
		t.Fatalf("route final = %v", route["final"])
	}
	if _, err := BridgeConfig([]outbounds.Mapped{mapped}, "myexit", 0); err == nil {
		t.Fatalf("port 0 should be rejected")
	}
	if _, err := BridgeConfig([]outbounds.Mapped{mapped}, "", 7891); err == nil {
		t.Fatalf("empty final should be rejected")
	}
}

func TestApplyConfigValidRestartsAndKeepsBackup(t *testing.T) {
	dir := t.TempDir()
	inst := testInstance(t, dir, nil)
	startTestInstance(t, inst)
	pid1 := inst.PID()
	oldPath := inst.ConfigPath()
	newConfig := []byte(`{"log": {"level": "warning"}, "outbounds": [{"type": "direct", "tag": "out"}]}`)
	if err := inst.ApplyConfig(context.Background(), newConfig); err != nil {
		t.Fatalf("ApplyConfig valid: %v", err)
	}
	if !inst.Running() {
		t.Fatalf("instance should be running after valid config update")
	}
	if inst.PID() == pid1 {
		t.Fatalf("config update should restart the process (same PID %d)", pid1)
	}
	got, err := os.ReadFile(oldPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(newConfig) {
		t.Fatalf("config file = %q, want new config", string(got))
	}
	backup, err := os.ReadFile(BackupPath(oldPath))
	if err != nil {
		t.Fatalf("old config should be backed up to .bak: %v", err)
	}
	if string(backup) != validConfig {
		t.Fatalf("backup = %q, want old config", string(backup))
	}
}

func TestApplyConfigInvalidKeepsOldConfigAndProcess(t *testing.T) {
	dir := t.TempDir()
	inst := testInstance(t, dir, nil)
	startTestInstance(t, inst)
	pid1 := inst.PID()
	bad := []byte(`{"BAD_CONFIG": true}`)
	err := inst.ApplyConfig(context.Background(), bad)
	if err == nil || !strings.Contains(err.Error(), "invalid config") {
		t.Fatalf("invalid config should fail with sing-box output, got %v", err)
	}
	if inst.PID() != pid1 || !inst.Running() {
		t.Fatalf("invalid config must keep the old process running (pid %d -> %d)", pid1, inst.PID())
	}
	got, err := os.ReadFile(inst.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != validConfig {
		t.Fatalf("config file changed on failed update: %q", string(got))
	}
	if _, err := os.Stat(BackupPath(inst.ConfigPath())); !os.IsNotExist(err) {
		t.Fatalf("failed update should not leave a backup")
	}
}

func TestApplyConfigNotJSONRejected(t *testing.T) {
	dir := t.TempDir()
	inst := testInstance(t, dir, nil)
	startTestInstance(t, inst)
	if err := inst.ApplyConfig(context.Background(), []byte(`{not json`)); err == nil {
		t.Fatalf("non-JSON config should be rejected before check")
	}
	if !inst.Running() {
		t.Fatalf("rejected update must keep the process running")
	}
}

func TestApplyConfigCrashRollsBack(t *testing.T) {
	dir := t.TempDir()
	inst := testInstance(t, dir, func(c *Config) {
		// The stub crashes when the config contains
		// CRASH_ON_RUN, so the new config passes `check` but
		// dies on start — exactly the rollback case.
		c.Restart = RestartPolicy{MaxRestarts: 0, InitialBackoff: 10 * time.Millisecond, MaxBackoff: 10 * time.Millisecond}
	})
	startTestInstance(t, inst)
	pid1 := inst.PID()
	crashing := []byte(`{"CRASH_ON_RUN": true, "outbounds": [{"type": "direct", "tag": "out"}]}`)
	err := inst.ApplyConfig(context.Background(), crashing)
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("crashing config should fail with a rollback note, got %v", err)
	}
	// Old config is back on disk and the old process is running.
	got, err := os.ReadFile(inst.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != validConfig {
		t.Fatalf("config file after rollback = %q, want old config", string(got))
	}
	if !inst.Running() {
		t.Fatalf("instance should be running on the old config after rollback (state %s)", inst.State())
	}
	if inst.PID() == pid1 {
		t.Fatalf("rollback restart should produce a new PID")
	}
	// The crashing config must not be the live one.
	if strings.Contains(inst.LastOutput(), "CRASH_ON_RUN") {
		t.Fatalf("live process should not be the crashing one")
	}
}

func TestApplyConfigWhenStoppedOnlySwapsFile(t *testing.T) {
	dir := t.TempDir()
	inst := testInstance(t, dir, nil)
	newConfig := []byte(`{"log": {"level": "warning"}, "outbounds": [{"type": "direct", "tag": "out"}]}`)
	if err := inst.ApplyConfig(context.Background(), newConfig); err != nil {
		t.Fatalf("ApplyConfig while stopped: %v", err)
	}
	got, err := os.ReadFile(inst.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(newConfig) {
		t.Fatalf("config file = %q", string(got))
	}
	if inst.Running() {
		t.Fatalf("ApplyConfig must not start a stopped instance")
	}
}

func TestBridgeConfigWireGuardEndpoint(t *testing.T) {
	// WireGuard lands as an endpoint, not an outbound; the bridge
	// final may point at it.
	mapped := outbounds.Mapped{Endpoint: outbounds.Endpoint{"type": "wireguard", "tag": "wg1"}}
	raw, err := BridgeConfig([]outbounds.Mapped{mapped}, "wg1", 7892)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg["endpoints"]; !ok {
		t.Fatalf("bridge config should carry the wireguard endpoint, got %s", string(raw))
	}
}
