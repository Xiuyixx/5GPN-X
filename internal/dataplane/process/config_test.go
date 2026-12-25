package process

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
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
	if cfg["socks-port"] != float64(7891) || cfg["allow-lan"] != false || cfg["bind-address"] != "127.0.0.1" || cfg["mixed-port"] != float64(0) {
		t.Fatalf("expected loopback-only SOCKS listener: %s", raw)
	}
	for _, k := range []string{"tun", "sniffer", "port", "redir-port", "tproxy-port"} {
		if _, exists := cfg[k]; exists {
			t.Fatalf("unexpected %s in bridge: %s", k, raw)
		}
	}
	proxies, ok := cfg["proxies"].([]any)
	if !ok || len(proxies) != 1 {
		t.Fatalf("expected one proxy: %s", raw)
	}
	proxy, _ := proxies[0].(map[string]any)
	name, _ := proxy["name"].(string)
	rules, ok := cfg["rules"].([]any)
	if name == "" || proxy["type"] != "direct" || !ok || len(rules) != 14 || rules[12] != "MATCH,"+name || rules[13] != "MATCH,REJECT" {
		t.Fatalf("expected routing through the mapped proxy with a reject fallback: %s", raw)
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
	newConfig := []byte(`{"log-level":"warning","socks-port":7891,"allow-lan":false,"rules":["MATCH,DIRECT"]}`)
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
		t.Fatalf("invalid config should fail with mihomo output, got %v", err)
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
		// CRASH_ON_RUN, so the new config passes `-t` but
		// dies on start — exactly the rollback case.
		c.Restart = RestartPolicy{MaxRestarts: 0, InitialBackoff: 10 * time.Millisecond, MaxBackoff: 10 * time.Millisecond}
	})
	startTestInstance(t, inst)
	pid1 := inst.PID()
	crashing := []byte(`{"CRASH_ON_RUN":true,"socks-port":7891,"rules":["MATCH,DIRECT"]}`)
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
	newConfig := []byte(`{"log-level":"warning","socks-port":7891,"allow-lan":false,"rules":["MATCH,DIRECT"]}`)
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
	mapped, err := outbounds.FromWireGuard("wg1", migrate.WireGuardExit{
		Name: "wg1", Address: "10.6.0.2/32", Server: "wg.example.com", Port: 51820,
		PrivateKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", PublicKey: "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=",
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := BridgeConfig([]outbounds.Mapped{mapped}, "wg1", 7892)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	proxies, ok := cfg["proxies"].([]any)
	if !ok || len(proxies) != 1 || proxies[0].(map[string]any)["type"] != "wireguard" {
		t.Fatalf("bridge config should carry the wireguard endpoint, got %s", string(raw))
	}
}
