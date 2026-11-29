package install

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
)

// writeExistingRuntimeConfig drops a minimal deployed 5gpn-go.json +
// .domain into the fixture's ConfDir, the way a previous install
// leaves them.
func writeExistingRuntimeConfig(t *testing.T, ins *Installer, domain string, final string) {
	t.Helper()
	cfg := config.Config{
		Final: final,
		DNS: config.DNSConfig{
			GatewayIP:      "172.22.0.1",
			RemoteUpstream: []string{"1.1.1.1", "8.8.8.8"},
			LocalUpstream:  []string{"223.5.5.5"},
		},
		Bot: config.BotConfig{Token: "tok"},
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(ins.Paths.ConfDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ins.runtimeConfigPath(), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ins.Paths.ConfDir(), ".domain"), []byte(domain+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReadExistingConfig(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins
	// A stored legacy "smart" FINAL is migrated on read: the
	// removed mode means a local default exit (DIRECT).
	writeExistingRuntimeConfig(t, ins, "kept.example.com", "smart")
	got, err := ReadExistingConfig(ins.runtimeConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if got.Domain != "kept.example.com" || got.Final != "DIRECT" || got.GatewayIP != "172.22.0.1" {
		t.Fatalf("ReadExistingConfig = %+v", got)
	}
	if len(got.RemoteDNS) != 2 || got.RemoteDNS[0] != "1.1.1.1" || len(got.LocalDNS) != 1 {
		t.Fatalf("upstreams = %v / %v", got.RemoteDNS, got.LocalDNS)
	}
	if !got.BotConfigured {
		t.Error("BotConfigured must be true when the config carries a token")
	}

	// Missing file, unparseable file, missing .domain and missing
	// final egress all refuse the re-use.
	if _, err := ReadExistingConfig(filepath.Join(t.TempDir(), "nope.json")); err == nil {
		t.Error("missing config must be an error")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte("{not json"), 0o644)
	if _, err := ReadExistingConfig(bad); err == nil {
		t.Error("unparseable config must be an error")
	}
	noDomain := t.TempDir()
	data, _ := json.Marshal(config.Config{Final: "smart"})
	os.WriteFile(filepath.Join(noDomain, "5gpn-go.json"), data, 0o644)
	if _, err := ReadExistingConfig(filepath.Join(noDomain, "5gpn-go.json")); err == nil {
		t.Error("config without .domain must be an error")
	}
	noFinal := t.TempDir()
	data, _ = json.Marshal(config.Config{})
	os.WriteFile(filepath.Join(noFinal, "5gpn-go.json"), data, 0o644)
	os.WriteFile(filepath.Join(noFinal, ".domain"), []byte("x.example.com\n"), 0o644)
	if _, err := ReadExistingConfig(filepath.Join(noFinal, "5gpn-go.json")); err == nil {
		t.Error("config without final egress must be an error")
	}
}

// TestInstallReusesExistingConfig pins the 5gpn-next re-run rule: a
// second Install without FGPN_FORCE_RECONFIG updates the binaries
// and the units but keeps the operator's configuration — the
// domain, the DNS state and the iOS profile are untouched.
func TestInstallReusesExistingConfig(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins
	writeExistingRuntimeConfig(t, ins, "kept.example.com", "smart")
	// A pre-existing mobileconfig would prove regeneration if it
	// changed; none exists yet, and the re-run must not create one.
	if err := ins.Install(context.Background()); err != nil {
		t.Fatalf("Install (re-run) = %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(ins.Paths.ConfDir(), ".domain")); err != nil || strings.TrimSpace(string(data)) != "kept.example.com" {
		t.Errorf(".domain = %q, %v (must keep the existing domain)", data, err)
	}
	if _, err := os.Stat(filepath.Join(ins.Paths.WWWDir(), "ios-dot.mobileconfig")); !os.IsNotExist(err) {
		t.Error("re-run must not regenerate the iOS profile")
	}
	// Binaries and units still updated.
	ev := *fx.events
	if eventIndex(ev, "build:5gpn-go") < 0 || eventIndex(ev, "build:5gpn-ctl") < 0 {
		t.Errorf("re-run must rebuild the binaries: %v", ev)
	}
	if !fx.ctl.saw("enable", UnitGateway) || !fx.ctl.saw("restart", UnitGateway) {
		t.Error("re-run must enable and restart the gateway")
	}
	logData, err := os.ReadFile(ins.Paths.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logData), "certificate kept (existing config reused") {
		t.Errorf("install log must record the certificate skip:\n%s", logData)
	}
	if !strings.Contains(string(logData), "stage completed: 收集参数") {
		t.Errorf("install log must record the collect-params stage:\n%s", logData)
	}
}

// TestInstallRefusesUnparseableExistingConfig pins the refusal:
// a present-but-broken runtime config stops the run before
// anything is overwritten.
func TestInstallRefusesUnparseableExistingConfig(t *testing.T) {
	fx := testInstaller(t)
	ins := fx.ins
	if err := os.MkdirAll(ins.Paths.ConfDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ins.runtimeConfigPath(), []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ins.Paths.ConfDir(), ".domain"), []byte("kept.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ins.Install(context.Background()); err == nil {
		t.Fatal("Install over an unparseable config must fail")
	}
	if data, err := os.ReadFile(filepath.Join(ins.Paths.ConfDir(), ".domain")); err != nil || strings.TrimSpace(string(data)) != "kept.example.com" {
		t.Errorf(".domain = %q, %v (must be untouched after refusal)", data, err)
	}
	if _, err := os.Stat(filepath.Join(ins.Paths.BinDir(), "5gpn-go")); !os.IsNotExist(err) {
		t.Error("refused install must not have built the binary")
	}
}

// TestInstallForceReconfigRegenerates pins FGPN_FORCE_RECONFIG=1:
// with it set, a re-run re-generates the configuration from the
// (fresh) env values instead of reusing the old one.
func TestInstallForceReconfigRegenerates(t *testing.T) {
	t.Setenv("FGPN_FORCE_RECONFIG", "1")
	fx := testInstaller(t)
	ins := fx.ins
	writeExistingRuntimeConfig(t, ins, "kept.example.com", "smart")
	if err := ins.Install(context.Background()); err != nil {
		t.Fatalf("Install (forced) = %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(ins.Paths.ConfDir(), ".domain")); err != nil || strings.TrimSpace(string(data)) != "dns.example.com" {
		t.Errorf(".domain = %q, %v (forced re-run must regenerate from env)", data, err)
	}
	if _, err := os.Stat(filepath.Join(ins.Paths.WWWDir(), "ios-dot.mobileconfig")); err != nil {
		t.Errorf("forced re-run must regenerate the iOS profile: %v", err)
	}
}
