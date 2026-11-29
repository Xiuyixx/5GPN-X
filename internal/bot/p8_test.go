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
	"github.com/Xiuyixx/5GPN-X/internal/monitor"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// P8: Bot menu entries for the SwitchEgress safety valve, probe
// diagnosis and monitor health settings. The five tgbot.py menus
// are untouched (golden tests in model_test.go still pass); the
// new entries hang off the status card plus two new text commands.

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
	screenHas(t, s, "💓 健康监控", "menu:monitor")
}

func TestMonitorMenuButtons(t *testing.T) {
	s := MonitorMenu(3, 30, false)
	screenHas(t, s, "阈值 2 次", "mon:thr:2")
	screenHas(t, s, "阈值 3 次", "mon:thr:3")
	screenHas(t, s, "阈值 5 次", "mon:thr:5")
	screenHas(t, s, "冷却 15 分钟", "mon:cd:15")
	screenHas(t, s, "冷却 30 分钟", "mon:cd:30")
	screenHas(t, s, "冷却 60 分钟", "mon:cd:60")
	screenHas(t, s, "🔕 关闭告警", "mon:off")
	screenHas(t, s, "« 返回", "menu:main")

	off := MonitorMenu(3, 30, true)
	screenHas(t, off, "🔔 开启告警", "mon:on")
}

func TestMonitorStateText(t *testing.T) {
	text := MonitorStateText(3, 30, false, true)
	if !strings.Contains(text, "3") || !strings.Contains(text, "30") || !strings.Contains(text, "开启") {
		t.Fatalf("wired text missing settings: %q", text)
	}
	if strings.Contains(text, "未接入") {
		t.Fatalf("wired text must not warn about unwired monitor: %q", text)
	}
	unwired := MonitorStateText(3, 30, true, false)
	if !strings.Contains(unwired, "未接入") {
		t.Fatalf("unwired text must say the monitor is not wired: %q", unwired)
	}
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

func TestLiveOpsMonitorSettingsWired(t *testing.T) {
	m := manage.New(config.Default(), "")
	m.SetMonitor(monitor.New())
	ops := NewLiveOps(LiveOpsOptions{Manager: m})

	text := ops.MonitorSettings(context.Background())
	if !strings.Contains(text, "3") || !strings.Contains(text, "30") {
		t.Fatalf("settings text must show defaults 3/30: %q", text)
	}
	if strings.Contains(text, "未接入") {
		t.Fatalf("wired monitor must not report unwired: %q", text)
	}

	out := ops.SetMonitorAlerts(context.Background(), 5, 15, nil)
	if !strings.Contains(out, "✅") {
		t.Fatalf("threshold/cooldown change must succeed: %q", out)
	}
	if after, cd, disabled := m.MonitorSettings(); after != 5 || cd != 15 || disabled {
		t.Fatalf("MonitorSettings() = (%d, %d, %v), want (5, 15, false)", after, cd, disabled)
	}

	// Threshold-only change leaves the cooldown alone.
	if out := ops.SetMonitorAlerts(context.Background(), 2, 0, nil); !strings.Contains(out, "✅") {
		t.Fatalf("threshold-only change must succeed: %q", out)
	}
	if after, cd, _ := m.MonitorSettings(); after != 2 || cd != 15 {
		t.Fatalf("after threshold-only change: (%d, %d), want (2, 15)", after, cd)
	}

	// Toggle off: alerts disabled, sampling untouched (Disabled
	// only gates Notify — see monitor.recordProbe).
	off := true
	if out := ops.SetMonitorAlerts(context.Background(), 0, 0, &off); !strings.Contains(out, "✅") {
		t.Fatalf("disable must succeed: %q", out)
	}
	if _, _, disabled := m.MonitorSettings(); !disabled {
		t.Fatal("alerts must be disabled after mon:off")
	}
	on := false
	if out := ops.SetMonitorAlerts(context.Background(), 0, 0, &on); !strings.Contains(out, "✅") {
		t.Fatalf("enable must succeed: %q", out)
	}
	if _, _, disabled := m.MonitorSettings(); disabled {
		t.Fatal("alerts must be enabled after mon:on")
	}

	// Out-of-range values are rejected, never clamped silently.
	if out := ops.SetMonitorAlerts(context.Background(), 99, 0, nil); !strings.Contains(out, "阈值无效") {
		t.Fatalf("bad threshold must be rejected: %q", out)
	}
	if out := ops.SetMonitorAlerts(context.Background(), 0, 99999, nil); !strings.Contains(out, "冷却期无效") {
		t.Fatalf("bad cooldown must be rejected: %q", out)
	}
}

// TestLiveOpsMonitorSettingsUnwired: the Bot process has no monitor
// (it lives in the gateway process). Settings read as the persisted
// values (defaults when nothing was ever persisted) with an explicit
// "not wired" note, and edits succeed by persisting into the shared
// config — the Bot then signals the gateway to reload right away
// (P7 closed loop), so the change takes effect immediately. An
// unwired edit is no longer an error.
func TestLiveOpsMonitorSettingsUnwired(t *testing.T) {
	m := manage.New(config.Default(), "")
	ops := NewLiveOps(LiveOpsOptions{Manager: m})
	if text := ops.MonitorSettings(context.Background()); !strings.Contains(text, "未接入") {
		t.Fatalf("unwired settings must warn: %q", text)
	}
	if out := ops.SetMonitorAlerts(context.Background(), 5, 15, nil); !strings.Contains(out, "✅") || !strings.Contains(out, "已写入配置") {
		t.Fatalf("unwired edit must persist: %q", out)
	}
	if after, cd, disabled, wired := ops.MonitorState(context.Background()); after != 5 || cd != 15 || disabled || wired {
		t.Fatalf("unwired state = (%d, %d, %v, %v), want (5, 15, false, false)", after, cd, disabled, wired)
	}
}

// TestLiveOpsMonitorSettingsReloadsGateway: the Bot and the gateway
// are separate processes sharing only the config file. A monitor
// alert edit that only writes the file leaves the live monitor
// alerting with the old settings until some unrelated reload
// happens — the "I turned alerts off but they keep coming" bug.
// SetMonitorAlerts must signal the gateway to reload right after
// writing, the same discipline as fix11's exit switch and fix12's
// app set.
func TestLiveOpsMonitorSettingsReloadsGateway(t *testing.T) {
	m := manage.New(config.Default(), "")
	m.SetMonitor(monitor.New())
	var reloads int
	ops := NewLiveOps(LiveOpsOptions{
		Manager:       m,
		ReloadGateway: func(ctx context.Context) error { reloads++; return nil },
	})
	off := true
	out := ops.SetMonitorAlerts(context.Background(), 0, 0, &off)
	if !strings.Contains(out, "✅") {
		t.Fatalf("disable must succeed: %q", out)
	}
	if reloads != 1 {
		t.Fatalf("ReloadGateway called %d times, want 1 (alert policy must reach the gateway)", reloads)
	}
	if _, _, disabled := m.MonitorSettings(); !disabled {
		t.Fatal("alerts must be disabled after mon:off")
	}

	// A reload failure must be surfaced, not swallowed: the setting
	// is saved, but the user must know it is not live yet.
	ops = NewLiveOps(LiveOpsOptions{
		Manager:       m,
		ReloadGateway: func(ctx context.Context) error { return errTestReload },
	})
	out = ops.SetMonitorAlerts(context.Background(), 3, 30, nil)
	if !strings.Contains(out, "✅") || !strings.Contains(out, "⚠️") {
		t.Fatalf("reload failure must warn while keeping the save: %q", out)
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
	ops := NewLiveOps(LiveOpsOptions{Manager: m, ExitIP: func(context.Context) string { return "1.2.3.4" }})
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
	ops := NewLiveOps(LiveOpsOptions{Manager: m, ExitIP: func(context.Context) string { return "1.2.3.4" }})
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
	ops.MonitorSettings = func(ctx context.Context) string {
		return "💓 <b>健康监控设置</b>\n\n告警阈值：连续 <b>3</b> 次探测失败\n冷却期：<b>30</b> 分钟\n告警：<b>开启</b>"
	}
	ops.MonitorState = func(ctx context.Context) (int, int, bool, bool) { return 3, 30, false, true }
	ops.SetMonitorAlerts = func(ctx context.Context, after, cooldownMin int, disabled *bool) string {
		return "✅ <b>健康监控设置已更新</b>（已写入配置，网关下次热重载后生效）"
	}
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
	if !f.contains("menu:probe") || !f.contains("menu:monitor") {
		t.Fatalf("status card must link probe/monitor: %v", f.bodies)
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

func TestHandlerMonitorFlow(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, p8StubOps())

	if err := h.Handle(context.Background(), cbUpdate(1, "menu:monitor")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("健康监控设置") || !f.contains("mon:thr:5") || !f.contains("mon:cd:60") {
		t.Fatalf("monitor screen not rendered: %v", f.bodies)
	}
	f.bodies = nil
	if err := h.Handle(context.Background(), cbUpdate(1, "mon:thr:5")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("健康监控设置已更新") || !f.contains("mon:thr:5") {
		t.Fatalf("threshold change must re-render the monitor screen: %v", f.bodies)
	}
	f.bodies = nil
	if err := h.Handle(context.Background(), cbUpdate(1, "mon:off")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("健康监控设置已更新") {
		t.Fatalf("alert toggle must report success: %v", f.bodies)
	}

	// /monitor opens the same screen.
	f.bodies = nil
	if err := h.Handle(context.Background(), msgUpdate(1, "/monitor")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("健康监控设置") {
		t.Fatalf("/monitor must open the monitor screen: %v", f.bodies)
	}
}
