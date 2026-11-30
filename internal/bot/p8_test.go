package bot

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// P8: Bot menu entries for the SwitchEgress safety valve and probe
// diagnosis. The five tgbot.py menus are untouched (golden tests
// in model_test.go still pass); the new entries hang off the status
// card plus a new text command.

func screenHas(t *testing.T, s Screen, text, data string) {
	t.Helper()
	for _, row := range s.Rows {
		for _, b := range row {
			if b.Text == text && b.Data == data {
				return
			}
		}
	}
	t.Fatalf("screen %v has no button %q/%q", s.Rows, text, data)
}

func TestStatusKBHasP8Entries(t *testing.T) {
	s := StatusKB()
	// The tgbot.py status keyboard (refresh + back) is unchanged.
	screenHas(t, s, "🔄 刷新", "act:status_refresh")
	screenHas(t, s, "« 返回", "menu:main")
	// P8 additions only.
	screenHas(t, s, "🩺 诊断", "menu:probe")
}

func TestValidateProbeTarget(t *testing.T) {
	for _, good := range []string{"example.com", "example.com:443", "1.2.3.4", "1.2.3.4:8443", "sub.example.co.uk:80"} {
		if err := ValidateProbeTarget(good); err != "" {
			t.Errorf("ValidateProbeTarget(%q) = %q, want valid", good, err)
		}
	}
	for _, bad := range []string{"", "not a host!", "example.com:0", "example.com:99999", "example.com:abc", "-bad-.com", "example.com:443:80"} {
		if err := ValidateProbeTarget(bad); err == "" {
			t.Errorf("ValidateProbeTarget(%q) = valid, want an error", bad)
		}
	}
}

// TestLiveOpsProbeRendersTrace runs the live Probe op against a
// loopback target: the policy layer decides (private IP → direct)
// and the connect layer fails explicitly under the PublicOnly
// guard, so the trace renders all five layers with a failure
// verdict instead of a bare error.
func TestLiveOpsProbeRendersTrace(t *testing.T) {
	m := manage.New(config.Default(), "")
	ops := NewLiveOps(LiveOpsOptions{Manager: m})
	out := ops.Probe(context.Background(), "127.0.0.1:9")
	if !strings.Contains(out, "probe 127.0.0.1:9") {
		t.Fatalf("probe output missing trace header: %q", out)
	}
	for _, layer := range []string{"入口", "策略", "出口", "连接"} {
		if !strings.Contains(out, layer) {
			t.Fatalf("probe output missing layer %q: %q", layer, out)
		}
	}
	if !strings.Contains(out, "诊断未通过") {
		t.Fatalf("loopback probe must report failure: %q", out)
	}
	if out2 := ops.Probe(context.Background(), "not a host!"); !strings.Contains(out2, "目标格式无效") {
		t.Fatalf("invalid target must be rejected, got %q", out2)
	}
}

// testBotManager opens a manager with a real exit store (same
// shape as manage.newTestManager) so the Bot switch entry can be
// exercised against SwitchEgress.
func testBotManager(t *testing.T) *manage.Manager {
	t.Helper()
	dir := t.TempDir()
	paths := manage.Paths{
		Config:   filepath.Join(dir, "conf", "5gpn-go.json"),
		ExitsDir: filepath.Join(dir, "exits"),
		Legacy: migrate.Paths{
			ConfDir:  filepath.Join(dir, "conf"),
			ExitsDir: filepath.Join(dir, "exits"),
			Rules:    filepath.Join(dir, "rules.conf"),
			// A temp WireGuard dir: the legacy-state migration
			// must never read the production /etc/wireguard,
			// which a non-root runner cannot open when it
			// exists (and which a clean CI runner lacks).
			WireGuardDir: filepath.Join(dir, "wg"),
		},
	}
	m, err := manage.Open(paths)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddExitURI("node1", "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@10.0.0.1:8388#Tokyo"); err != nil {
		t.Fatalf("AddExitURI: %v", err)
	}
	return m
}

// TestLiveOpsSetExitRefusesWithoutDomesticRules: the Bot switch
// entry (exit_set:) now goes through Manager.SwitchEgress. With no
// domestic rule sets and an unreachable refresh source, switching
// to a proxy exit must be refused explicitly and the current exit
// must stay local.
func TestLiveOpsSetExitRefusesWithoutDomesticRules(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "rulesets")
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	m := testBotManager(t)
	m.SetBuiltinSetSources([]ruleset.BuiltinSet{
		{Name: ruleset.BuiltinCNDomainName, URL: "http://127.0.0.1:1/cn.txt", Behavior: "domain", IntervalHours: 24},
		{Name: ruleset.BuiltinGeoIPCNName, URL: "http://127.0.0.1:1/cn-ip.txt", Behavior: "ipcidr", IntervalHours: 24},
	})
	ops := NewLiveOps(LiveOpsOptions{
		Manager: m,
		ExitIP:  func(context.Context) string { return "1.2.3.4" },
		// 1.2.11: SetExit verifies the gateway's published
		// live exit. The production reload is a no-op here
		// (no gateway service in tests), so simulate a
		// healthy reload that publishes the just-switched
		// exit as live.
		ReloadGateway: func(context.Context) error {
			if cur, err := m.ExitStore().CurrentExit(); err == nil {
				_ = m.PublishLiveExit(cur)
			}
			return nil
		},
	})
	out := ops.SetExit(context.Background(), "node1")
	if !strings.Contains(out, "❌") || !strings.Contains(out, "domestic direct rules not ready") {
		t.Fatalf("refused switch must name the safety valve: %q", out)
	}
	if cur, _ := m.ExitStore().CurrentExit(); cur != "local" {
		t.Fatalf("current exit = %q after refused switch, want local", cur)
	}
}

// TestLiveOpsSetExitSucceedsWithReadyRules: with the domestic sets
// seeded, the same Bot switch entry succeeds (no bridge resolver
// wired, so the verify gate is skipped, as in the manage-level
// SwitchEgress test).
func TestLiveOpsSetExitSucceedsWithReadyRules(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "rulesets")
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "cn-domain.list"), []byte("example.cn\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "geoip_cn.list"), []byte("10.0.0.0/8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := testBotManager(t)
	m.SetBuiltinSets(ruleset.LoadBuiltinSetsCached(ruleset.NewFetcher(cacheDir)).Sets)
	if !m.Engine().DomesticRulesReady() {
		t.Fatal("test setup: domestic rules must be ready")
	}
	ops := NewLiveOps(LiveOpsOptions{
		Manager: m,
		ExitIP:  func(context.Context) string { return "1.2.3.4" },
		// 1.2.11: SetExit verifies the gateway's published
		// live exit. The production reload is a no-op here
		// (no gateway service in tests), so simulate a
		// healthy reload that publishes the just-switched
		// exit as live.
		ReloadGateway: func(context.Context) error {
			if cur, err := m.ExitStore().CurrentExit(); err == nil {
				_ = m.PublishLiveExit(cur)
			}
			return nil
		},
	})
	out := ops.SetExit(context.Background(), "node1")
	if !strings.Contains(out, "✅ 已切换到") {
		t.Fatalf("ready-rules switch must succeed: %q", out)
	}
	if cur, _ := m.ExitStore().CurrentExit(); cur != "node1" {
		t.Fatalf("current exit = %q, want node1", cur)
	}
}

func p8StubOps() *Ops {
	ops := stubOps()
	ops.Probe = func(ctx context.Context, target string) string { return "🩺 PROBE-TRACE " + target }
	return ops
}

func TestHandlerProbeFlow(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, p8StubOps())

	// Status card now carries the probe entry.
	if err := h.Handle(context.Background(), cbUpdate(1, "act:status")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("menu:probe") {
		t.Fatalf("status card must link probe: %v", f.bodies)
	}

	// menu:probe prompts for a target; the reply runs the probe.
	f.bodies = nil
	if err := h.Handle(context.Background(), cbUpdate(1, "menu:probe")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("诊断") {
		t.Fatalf("probe prompt not shown: %v", f.bodies)
	}
	f.bodies = nil
	if err := h.Handle(context.Background(), msgUpdate(1, "example.com")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("PROBE-TRACE example.com") {
		t.Fatalf("probe result not rendered: %v", f.bodies)
	}

	// /probe <target> runs directly.
	f.bodies = nil
	if err := h.Handle(context.Background(), msgUpdate(1, "/probe example.org:8443")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("PROBE-TRACE example.org:8443") {
		t.Fatalf("/probe result not rendered: %v", f.bodies)
	}

	// An invalid target is rejected with a prompt to retry, and
	// the pending flow stays open.
	f.bodies = nil
	if err := h.Handle(context.Background(), msgUpdate(1, "/probe")); err != nil {
		t.Fatal(err)
	}
	if err := h.Handle(context.Background(), msgUpdate(1, "not a host!")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("目标格式无效") {
		t.Fatalf("invalid probe target must be rejected: %v", f.bodies)
	}
}
