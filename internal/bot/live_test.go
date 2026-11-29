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
	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/service"
)

type fakeCtl struct {
	statuses         map[string]string
	restarts         []string
	reloadErr        error
	restartErr       error
	downAfterRestart bool
}

func (f *fakeCtl) DaemonReload(ctx context.Context) error { return nil }
func (f *fakeCtl) Enable(ctx context.Context, unit string, now bool) error {
	return nil
}
func (f *fakeCtl) Disable(ctx context.Context, unit string, now bool) error { return nil }
func (f *fakeCtl) Start(ctx context.Context, unit string) error             { return nil }
func (f *fakeCtl) Stop(ctx context.Context, unit string) error              { return nil }
func (f *fakeCtl) Restart(ctx context.Context, unit string) error {
	f.restarts = append(f.restarts, unit)
	if f.downAfterRestart {
		if f.statuses == nil {
			f.statuses = map[string]string{}
		}
		f.statuses[unit] = "inactive"
	}
	return f.restartErr
}
func (f *fakeCtl) Reload(ctx context.Context, unit string) error { return f.reloadErr }
func (f *fakeCtl) Status(ctx context.Context, unit string) string {
	if s, ok := f.statuses[unit]; ok {
		return s
	}
	return "active"
}
func (f *fakeCtl) UnitFileExists(ctx context.Context, unit string) bool { return true }

func testLiveOps(t *testing.T) (*Ops, string, *fakeCtl, *rules.Store) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PGW_ROUTING_LOCK_FILE", filepath.Join(dir, "routing.lock"))
	mosdnsDir := filepath.Join(dir, "mosdns")
	confDir := filepath.Join(dir, "conf")
	wwwDir := filepath.Join(dir, "www")
	for _, d := range []string{mosdnsDir, confDir, wwwDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rulesPath := filepath.Join(dir, "rules.conf")
	defaultPath := filepath.Join(dir, "rules-default.conf")
	if err := os.WriteFile(defaultPath, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	// Local classical ruleset file: Regen resolves RULE-SET lines, and
	// a remote URL would need network access in tests.
	rsPath := filepath.Join(dir, "openai.txt")
	if err := os.WriteFile(rsPath, []byte("openai.com\nchatgpt.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulesPath, []byte("DOMAIN-SUFFIX,google.com,us\nDOMAIN-SUFFIX,example.com,direct\nRULE-SET,"+rsPath+",us\nFINAL,us\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := rules.NewStore()
	store.RulesPath = rulesPath
	store.DefaultPath = defaultPath
	store.LockFile = filepath.Join(dir, "routing.lock")
	store.RulesetCache = filepath.Join(dir, "rulesets")
	store.CurrentExit = ""
	store.ExitExists = func(string) bool { return true }
	store.ListExits = func() []string { return []string{"us"} }
	ctl := &fakeCtl{statuses: map[string]string{}}
	ops := NewLiveOps(LiveOpsOptions{
		Rules:     store,
		Systemctl: ctl,
		MosdnsDir: mosdnsDir,
		ConfDir:   confDir,
		WWWDir:    wwwDir,
		ExitIP:    func(context.Context) string { return "" },
	})
	return ops, dir, ctl, store
}

func TestLiveOpsShowRulesAndRuleSets(t *testing.T) {
	ops, _, _, _ := testLiveOps(t)
	ctx := context.Background()
	got := ops.ShowRules(ctx)
	if !strings.Contains(got, "📋 <b>当前分流规则</b>（4 条）") || !strings.Contains(got, "1. DOMAIN-SUFFIX,google.com,us") {
		t.Fatalf("ShowRules = %q", got)
	}
	got = ops.ShowRuleSets(ctx)
	// Python shortens URLs over 50 chars in this view (op_show_rulesets).
	if !strings.Contains(got, "📚 <b>当前规则集</b>（1 个）") || !strings.Contains(got, "→ <b>us</b>") {
		t.Fatalf("ShowRuleSets = %q", got)
	}
}

func TestLiveOpsSetAndDeleteRules(t *testing.T) {
	ops, dir, _, store := testLiveOps(t)
	ctx := context.Background()
	// AddRule appends (tgbot.py op_add_rule appends to the end).
	if got := ops.AddRule(ctx, "DOMAIN-SUFFIX,added.com,us"); !strings.Contains(got, "分流规则已更新") {
		t.Fatalf("AddRule = %q", got)
	}
	lines, err := rules.LoadFile(store.RulesPath)
	if err != nil {
		t.Fatal(err)
	}
	// Inserted before the trailing FINAL line (which must stay last).
	// fix13: the write canonicalises a bare exit name to proxy:<exit>.
	if len(lines) < 2 || lines[len(lines)-2] != "DOMAIN-SUFFIX,added.com,proxy:us" || lines[len(lines)-1] != "FINAL,proxy:us" {
		t.Fatalf("added rule not before FINAL: %v", lines)
	}
	// Delete the first plain rule by token.
	entries := ops.RuleEntries(ctx)
	if len(entries) == 0 {
		t.Fatal("no rule entries")
	}
	if got := ops.DeleteRule(ctx, entries[0].Index, entries[0].Token); !strings.Contains(got, "分流规则已更新") {
		t.Fatalf("DeleteRule = %q", got)
	}
	if got := ops.ShowRules(ctx); strings.Contains(got, "google.com") {
		t.Fatalf("deleted rule still present: %q", got)
	}
	// Stale token is rejected.
	if got := ops.DeleteRule(ctx, 0, "deadbeef00"); got != "规则列表已经变化，请返回后重新打开删除列表。" {
		t.Fatalf("stale delete = %q", got)
	}
	// Delete the ruleset.
	rsEntries := ops.RuleSetEntries(ctx)
	if len(rsEntries) != 1 {
		t.Fatalf("ruleset entries = %v", rsEntries)
	}
	if got := ops.DeleteRuleSet(ctx, rsEntries[0].Index, rsEntries[0].Token); !strings.Contains(got, "分流规则已更新") {
		t.Fatalf("DeleteRuleSet = %q", got)
	}
	if got := ops.ShowRuleSets(ctx); !strings.Contains(got, "还没有规则集") {
		t.Fatalf("ruleset still present: %q", got)
	}
	_ = dir
}

func TestLiveOpsSetRulesReplaces(t *testing.T) {
	ops, _, _, store := testLiveOps(t)
	ctx := context.Background()
	if got := ops.SetRules(ctx, "DOMAIN-SUFFIX,only.com,direct\nFINAL,direct\n"); !strings.Contains(got, "（2 条）") {
		t.Fatalf("SetRules = %q", got)
	}
	lines, _ := rules.LoadFile(store.RulesPath)
	if len(lines) != 2 || lines[0] != "DOMAIN-SUFFIX,only.com,direct" {
		t.Fatalf("rules file = %v", lines)
	}
}

func TestLiveOpsDotStatusAndIOSURL(t *testing.T) {
	ops, dir, _, _ := testLiveOps(t)
	ctx := context.Background()
	mosdnsDir := filepath.Join(dir, "mosdns")
	_ = os.WriteFile(filepath.Join(mosdnsDir, ".domain"), []byte("dns.example.com\n"), 0o644)
	_ = os.WriteFile(filepath.Join(mosdnsDir, ".remote_dns"), []byte("1.1.1.1 8.8.8.8\n"), 0o644)
	_ = os.WriteFile(filepath.Join(mosdnsDir, ".local_dns"), []byte("223.5.5.5\n"), 0o644)
	got := ops.DotStatus(ctx)
	if !strings.Contains(got, "当前域名：<code>dns.example.com</code>") ||
		!strings.Contains(got, "国际 DNS：<code>1.1.1.1 8.8.8.8</code>") ||
		!strings.Contains(got, "国内 DNS：<code>223.5.5.5</code>") ||
		!strings.Contains(got, "未知（未找到证书）") {
		t.Fatalf("DotStatus = %q", got)
	}
	url, ok := ops.IOSURL(ctx)
	if !ok || url != "http://dns.example.com:8111/ios-dot.mobileconfig" {
		t.Fatalf("IOSURL = %q %v", url, ok)
	}
}

func TestLiveOpsDotDomainValidation(t *testing.T) {
	ops, _, _, _ := testLiveOps(t)
	ctx := context.Background()
	if text, failed := ops.SetDotDomain(ctx, "not a domain"); failed != "" || !strings.Contains(text, "域名格式无效") {
		t.Fatalf("SetDotDomain = %q %q", text, failed)
	}
	if got, changed := ops.ForceSetDotDomain(ctx, "bad"); got != "域名格式无效。" || changed {
		t.Fatalf("ForceSetDotDomain = %q %v", got, changed)
	}
	if got := ops.SetDNS(ctx, "remote", "not-an-ip"); got != "DNS 格式无效。支持 IP 或 IP:53；多个地址用空格或逗号分隔。" {
		t.Fatalf("SetDNS = %q", got)
	}
}

func TestLiveOpsRestart(t *testing.T) {
	ops, _, ctl, _ := testLiveOps(t)
	ctx := context.Background()
	// No manager is wired in testLiveOps, so the current exit is
	// "local" (no bridge): restart = gateway + iOS socket (D26).
	ctl.statuses["5gpn-ios-profile.socket"] = "inactive"
	got := ops.RestartServices(ctx)
	if !strings.Contains(got, "部分服务重启异常") || !strings.Contains(got, "❌ 5gpn-ios-profile（inactive）") {
		t.Fatalf("RestartServices = %q", got)
	}
	if want := RestartServiceUnits("local"); len(ctl.restarts) != len(want) {
		t.Fatalf("restarts = %v, want %v", ctl.restarts, want)
	}
}

// TestLiveOpsStatusNewArchitecture (M14 D26/D27): the status card
// lists the gateway, the iOS socket and the Bot — never the retired
// units — and the server-metrics block renders on success.
func TestLiveOpsStatusNewArchitecture(t *testing.T) {
	ops, _, _, _ := testLiveOps(t)
	ctx := context.Background()
	got := ops.Status(ctx)
	for _, want := range []string{"✅ 5gpn-go", "✅ iOS 描述文件", "✅ Telegram Bot", "🖥 <b>服务器</b>"} {
		if !strings.Contains(got, want) {
			t.Fatalf("Status missing %q:\n%s", want, got)
		}
	}
	for _, retired := range []string{"mosdns", "sniproxy", "wa-shim", "quic-proxy"} {
		if strings.Contains(got, retired) {
			t.Fatalf("Status still lists retired %q:\n%s", retired, got)
		}
	}
	// Current exit is "local" here, so no sing-box row appears.
	if strings.Contains(got, "sing-box") {
		t.Fatalf("Status shows a bridge row for local:\n%s", got)
	}
}

// TestLiveOpsStatusMetricsFailure (M14 D27): when the metrics sample
// fails, the card keeps rendering and appends the old failure line
// instead of a degraded metrics block.
func TestLiveOpsStatusMetricsFailure(t *testing.T) {
	ops, _, _, _ := testLiveOps(t)
	ctx := context.Background()
	old := procRoot
	procRoot = t.TempDir() // no /proc/stat here: sampling fails
	t.Cleanup(func() { procRoot = old })
	got := ops.Status(ctx)
	if !strings.Contains(got, "（服务器指标获取失败：") {
		t.Fatalf("Status missing metrics failure line:\n%s", got)
	}
	if strings.Contains(got, "🖥 <b>服务器</b>") {
		t.Fatalf("Status rendered a metrics block despite failure:\n%s", got)
	}
	if !strings.Contains(got, "✅ 5gpn-go") {
		t.Fatalf("Status card broke on metrics failure:\n%s", got)
	}
}

func TestLiveOpsUpdateRulesCountsOnDiskLists(t *testing.T) {
	ops, dir, ctl, _ := testLiveOps(t)
	ctx := context.Background()
	// P2: the counts come from the builtin rule-set cache
	// (Loyalsoldier cn-domain / geoip:cn), not the mosdns lists.
	cacheDir := filepath.Join(dir, "rulesets")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	_ = os.WriteFile(filepath.Join(cacheDir, "cn-domain.list"), []byte("google.com\nyoutube.com\nx.com\n"), 0o644)
	_ = os.WriteFile(filepath.Join(cacheDir, "geoip_cn.list"), []byte("1.0.1.0/24\n1.0.2.0/23\n"), 0o644)
	got := ops.UpdateRules(ctx)
	if !strings.Contains(got, "规则已更新") || !strings.Contains(got, "cn-domain：3 域名") || !strings.Contains(got, "geoip:cn：2 前缀") {
		t.Fatalf("UpdateRules = %q", got)
	}
	found := false
	for _, u := range ctl.restarts {
		if u == GatewayService {
			found = true
		}
	}
	if !found {
		t.Fatalf("gateway was not restarted: %v", ctl.restarts)
	}
}

func TestLiveOpsUpdateRulesNoCacheFails(t *testing.T) {
	ops, dir, ctl, _ := testLiveOps(t)
	ctx := context.Background()
	t.Setenv("PGW_RULESET_CACHE", filepath.Join(dir, "empty-rulesets"))
	got := ops.UpdateRules(ctx)
	if !strings.Contains(got, "规则更新失败") {
		t.Fatalf("UpdateRules without cache = %q, want a failure", got)
	}
	for _, u := range ctl.restarts {
		if u == GatewayService {
			t.Fatalf("gateway must not restart when there is no cache: %v", ctl.restarts)
		}
	}
}

var _ = service.RealSystemctl{}

// TestLiveOpsStatusShowsDefaultExitAndType pins the 21:52 fix: the
// status card shows the default exit by name and protocol type, and
// never the old "smart (?)" — smart was not a real exit, so its
// type lookup came back empty and rendered "?".
func TestLiveOpsStatusShowsDefaultExitAndType(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf")
	exitsDir := filepath.Join(dir, "exits")
	wgDir := filepath.Join(dir, "wg")
	mosdnsDir := filepath.Join(dir, "mosdns")
	wwwDir := filepath.Join(dir, "www")
	for _, d := range []string{confDir, exitsDir, wgDir, mosdnsDir, wwwDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "us", Type: "shadowsocks"})
	cfg.Final = "DIRECT"
	cfg.DefaultExit = "local"
	if err := cfg.Save(filepath.Join(confDir, "5gpn-go.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "current-exit"), []byte("local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(exitsDir, "us.type"), []byte("shadowsocks\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mgr, err := manage.Open(manage.Paths{
		Config:   filepath.Join(confDir, "5gpn-go.json"),
		ExitsDir: exitsDir,
		Legacy:   migrate.Paths{ConfDir: confDir, ExitsDir: exitsDir, WireGuardDir: wgDir, Rules: filepath.Join(dir, "rules.conf"), MosDNSDir: mosdnsDir},
	})
	if err != nil {
		t.Fatal(err)
	}
	ops := NewLiveOps(LiveOpsOptions{
		Manager: mgr, Systemctl: &fakeCtl{statuses: map[string]string{}},
		MosdnsDir: mosdnsDir, ConfDir: confDir, WWWDir: wwwDir,
		ExitIP: func(context.Context) string { return "" },
	})
	ctx := context.Background()
	got := ops.Status(ctx)
	if !strings.Contains(got, "🌐 默认出口：<b>local</b>（本机直出）") {
		t.Fatalf("Status with local default missing the default-exit line:\n%s", got)
	}
	// Switch the default exit to the named exit (file write, the
	// way another process would): the card shows its type.
	if err := os.WriteFile(filepath.Join(confDir, "current-exit"), []byte("us\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got = ops.Status(ctx)
	if !strings.Contains(got, "🌐 默认出口：<b>us</b>（shadowsocks）") {
		t.Fatalf("Status with named default missing name+type:\n%s", got)
	}
	if strings.Contains(got, "(?)") || strings.Contains(got, "smart") {
		t.Fatalf("Status must never show (?) or smart:\n%s", got)
	}
	if got := ops.ExitsOverview(ctx); !strings.Contains(got, "🌐 默认出口：<b>us</b>（shadowsocks）") {
		t.Fatalf("ExitsOverview missing name+type:\n%s", got)
	}
	// A legacy "smart" value in the file reads as local.
	if err := os.WriteFile(filepath.Join(confDir, "current-exit"), []byte("smart\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got = ops.Status(ctx)
	if !strings.Contains(got, "🌐 默认出口：<b>local</b>（本机直出）") {
		t.Fatalf("Status with legacy smart value missing the local line:\n%s", got)
	}
	// And switching to smart is refused explicitly.
	if got := ops.SetExit(ctx, "smart"); !strings.Contains(got, "smart 模式已取消") {
		t.Fatalf("SetExit(smart) = %q, want the smart-removed message", got)
	}
}

// TestReloadGatewayVerifiesGatewayAfterRestartFallback pins the
// restart-fallback check: a reload that falls back to a restart
// must not report success when the gateway does not come back
// up. systemctl restart returning 0 only means the restart was
// issued.
func TestReloadGatewayVerifiesGatewayAfterRestartFallback(t *testing.T) {
	_, _, ctl, store := testLiveOps(t)
	// Hot reload fails, restart succeeds, gateway stays down.
	ctl.reloadErr = errTestReload
	ctl.downAfterRestart = true
	if store.DNSUpdater == nil {
		t.Fatal("NewLiveOps must wire store.DNSUpdater to reloadGateway")
	}
	err := store.DNSUpdater()
	if err == nil {
		t.Fatal("reloadGateway must fail when the gateway does not come up after the restart fallback")
	}
	if !strings.Contains(err.Error(), "未启动") {
		t.Fatalf("reloadGateway error = %v, want it to say the gateway did not come up", err)
	}
	if len(ctl.restarts) != 1 || ctl.restarts[0] != service.UnitGoRuntime {
		t.Fatalf("restarts = %v, want one restart of the gateway", ctl.restarts)
	}

	// Same failure, but the gateway does come back up: success.
	_, _, ctlB, storeB := testLiveOps(t)
	ctlB.reloadErr = errTestReload
	if err := storeB.DNSUpdater(); err != nil {
		t.Fatalf("reloadGateway with a successful restart fallback = %v, want nil", err)
	}
}
