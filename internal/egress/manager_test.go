package egress

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
)

func TestDefaultAndAppMutations(t *testing.T) {
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "WTT", Type: "socks5"})
	m := NewManager(cfg, "")
	if err := m.SetDefault("WTT"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetApp("chatgpt", "local"); err != nil {
		t.Fatal(err)
	}
	got := m.Snapshot()
	if got.Final != "WTT" || got.Apps["chatgpt"] != Direct {
		t.Fatalf("unexpected state: %#v", got)
	}
	if err := m.SetApp("chatgpt", ""); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Snapshot().Apps["chatgpt"]; ok {
		t.Fatal("app override was not removed")
	}
}

func TestUnknownTargetsAreRejected(t *testing.T) {
	m := NewManager(config.Default(), "")
	if err := m.SetDefault("missing"); err == nil {
		t.Fatal("unknown default accepted")
	}
	if err := m.SetApp("chatgpt", "missing"); err == nil {
		t.Fatal("unknown app target accepted")
	}
	if err := m.SetApp("missing", Direct); err == nil {
		t.Fatal("unknown app accepted")
	}
}

// TestSetDefaultRunsGate (D36): a wired Gate runs before a proxy
// exit becomes the default, and a refusal leaves the config
// untouched; "local" skips the gate. With no Gate wired the
// config-only existence check is all there is (production must
// wire the gate via manage.SwitchEgress).
func TestSetDefaultRunsGate(t *testing.T) {
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "WTT", Type: "socks5"})
	m := NewManager(cfg, "")
	m.Gate = func(ctx context.Context, name string) error {
		return fmt.Errorf("gate refused %q", name)
	}
	if err := m.SetDefault("WTT"); err == nil || !strings.Contains(err.Error(), "gate refused") {
		t.Fatalf("gated switch must be refused: %v", err)
	}
	if got := m.Snapshot(); got.DefaultExit != "local" || got.Final != "direct" {
		t.Fatalf("refused switch changed the config: %#v", got)
	}
	if err := m.SetDefault("local"); err != nil {
		t.Fatalf("local must skip the gate: %v", err)
	}
	m2 := NewManager(cfg, "")
	if err := m2.SetDefault("WTT"); err != nil {
		t.Fatalf("unwired manager must keep existence-only behaviour: %v", err)
	}
}
