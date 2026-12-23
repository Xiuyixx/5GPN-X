package bot

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// fix11: the whole exit section rewritten per 5gpn-next, at the
// Bot level. The Manager-level pins live in
// internal/manage/fix11_test.go.

// fix11Manager returns a Manager with domestic rules ready, exit
// node1 registered, and the Bot-process switch verifier wired to
// succeed (the fix10 temp-bridge verifier in production). The
// caller can re-wire the verifier to fail via SetSwitchVerifier.
func fix11Manager(t *testing.T) *manage.Manager {
	t.Helper()
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf")
	exitsDir := filepath.Join(dir, "exits")
	wgDir := filepath.Join(dir, "wg")
	for _, d := range []string{confDir, exitsDir, wgDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cacheDir := filepath.Join(dir, "rulesets")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "cn-domain.list"), []byte("example.cn\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "geoip_cn.list"), []byte("10.0.0.0/8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PGW_RULESET_CACHE", cacheDir)
	// Seed a TEST-NET-3 public gateway IP so tests can assert
	// the Bot never surfaces the server IP as an egress IP.
	if err := os.WriteFile(filepath.Join(confDir, "5gpn-go.json"), []byte("{\"dns\":{\"public_gateway_ip\":\"203.0.113.27\"}}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mgr, err := manage.Open(manage.Paths{
		Config:   filepath.Join(confDir, "5gpn-go.json"),
		ExitsDir: exitsDir,
		Legacy:   migrate.Paths{ConfDir: confDir, ExitsDir: exitsDir, WireGuardDir: wgDir, Rules: filepath.Join(dir, "rules.conf")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.AddExitURI("node1", "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@10.0.0.1:8388#node1"); err != nil {
		t.Fatalf("AddExitURI: %v", err)
	}
	mgr.SetBuiltinSets(ruleset.LoadBuiltinSetsCached(ruleset.NewFetcher(cacheDir)).Sets)
	if !mgr.Engine().DomesticRulesReady() {
		t.Fatal("test setup: domestic rules must be ready")
	}
	mgr.SetSwitchVerifier(func(context.Context, *egress.Exit) error { return nil })
	return mgr
}

// fix11LiveOps builds Ops over fix11Manager with a recording
// ReloadGateway (the systemctl reload the Bot sends the gateway)
// and an ExitIP stub returning "" (undetermined). The fake
// reload simulates a healthy gateway: it re-reads the
// just-switched current-exit and publishes it as the live
// exit, the way Manager.Reload does after a SIGHUP reload
// (1.2.11) -- so SetExit's live-exit verification sees the
// switch land. Tests for a failed reload use their own fake
// that does not publish.
func fix11LiveOps(t *testing.T) (*Ops, *manage.Manager, *[]string) {
	t.Helper()
	mgr := fix11Manager(t)
	var reloads []string
	ops := NewLiveOps(LiveOpsOptions{
		Manager:   mgr,
		Systemctl: &fakeCtl{statuses: map[string]string{}},
		ReloadGateway: func(context.Context) error {
			reloads = append(reloads, "5gpn-go.service")
			if cur, err := mgr.ExitStore().CurrentExit(); err == nil {
				_ = mgr.PublishLiveExit(cur)
			}
			return nil
		},
		ExitIP: func(context.Context) string { return "" },
		// 1.2.12: the verification poll moved to
		// manage.WaitLiveExit; shrink it here so a
		// failure-path SetExit does not wait the
		// production 10s.
		LiveExitPoll: manage.LiveExitPoll{
			Interval:  10 * time.Millisecond,
			Timeout:   100 * time.Millisecond,
			Freshness: 2 * time.Second,
		},
	})
	return ops, mgr, &reloads
}

func TestFix11ExitNamesIncludeLocal(t *testing.T) {
	ops, _, _ := fix11LiveOps(t)
	names := ops.ExitNames(context.Background())
	if len(names) == 0 || names[0] != "local" {
		t.Fatalf("ExitNames = %v, want local first", names)
	}
	found := false
	for _, n := range names {
		if n == "node1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ExitNames = %v, want node1 listed", names)
	}
}

func TestFix11ExitDetailMenuLocalHasSwitch(t *testing.T) {
	// Local is a first-class switch target: the detail page
	// must offer "设为默认出口" when local is not current.
	s := ExitDetailMenu("local", "node1")
	found := false
	for _, row := range s.Rows {
		for _, b := range row {
			if b.Data == "exit_set:local" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("ExitDetailMenu(local, node1) has no switch-to-local button: %+v", s.Rows)
	}
	// A saved default may not have reached the gateway: offer reapply, not a switch.
	s = ExitDetailMenu("local", "local")
	if len(s.Rows) != 2 || len(s.Rows[0]) != 1 || s.Rows[0][0].Data != "exit_set:local" || s.Rows[0][0].Text != "重新应用默认出口" {
		t.Fatalf("unexpected current local menu: %+v", s.Rows)
	}
	// A named exit keeps switch / test / rename / delete.
	s = ExitDetailMenu("node1", "local")
	var got []string
	for _, row := range s.Rows {
		for _, b := range row {
			got = append(got, b.Data)
		}
	}
	for _, want := range []string{"exit_set:node1", "exit_test:node1", "exit_rename:node1", "exit_delete:node1"} {
		found := false
		for _, g := range got {
			if g == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("ExitDetailMenu(node1, local) missing %q: %v", want, got)
		}
	}
}

func TestFix11BotSetExitReloadsGateway(t *testing.T) {
	ops, mgr, reloads := fix11LiveOps(t)
	ctx := context.Background()
	// Switch to the proxy: verified, switched, and the gateway
	// is signalled (the 02:04 root cause was the missing signal).
	got := ops.SetExit(ctx, "node1")
	if !strings.Contains(got, "已切换到") {
		t.Fatalf("SetExit(node1) = %q, want success", got)
	}
	if len(*reloads) != 1 {
		t.Fatalf("reloads = %v, want one gateway reload after switching to node1", *reloads)
	}
	cur, err := mgr.ExitStore().CurrentExit()
	if err != nil {
		t.Fatal(err)
	}
	if cur != "node1" {
		t.Fatalf("current exit = %q, want node1", cur)
	}
	// Switch back to local: always allowed, and the gateway is
	// signalled again.
	got = ops.SetExit(ctx, "local")
	if !strings.Contains(got, "已切回") {
		t.Fatalf("SetExit(local) = %q, want success", got)
	}
	if len(*reloads) != 2 {
		t.Fatalf("reloads = %v, want a second gateway reload after switching back to local", *reloads)
	}
	// A dead proxy is refused (the switch verifier fails) and
	// the gateway is NOT signalled -- the default never moves.
	mgr.SetSwitchVerifier(func(context.Context, *egress.Exit) error {
		return fmt.Errorf("node unreachable")
	})
	got = ops.SetExit(ctx, "node1")
	if !strings.Contains(got, "切换失败") {
		t.Fatalf("SetExit(dead node1) = %q, want a refusal", got)
	}
	if len(*reloads) != 2 {
		t.Fatalf("reloads = %v, want no reload after a refused switch", *reloads)
	}
	cur, err = mgr.ExitStore().CurrentExit()
	if err != nil {
		t.Fatal(err)
	}
	if cur != "local" {
		t.Fatalf("current exit = %q after refused switch, want local", cur)
	}
}

func TestFix11BotExitIPUndetermined(t *testing.T) {
	ops, _, _ := fix11LiveOps(t)
	got := ops.ExitsOverview(context.Background())
	// The probe is undetermined (the stub returns ""): the
	// overview must say so, never silently show the server IP.
	// The test manager is seeded with a TEST-NET-3 public
	// gateway IP, so a fallback that surfaced it would fail here.
	if !strings.Contains(got, "未确定") {
		t.Fatalf("ExitsOverview with undetermined IP must say so:\n%s", got)
	}
	if strings.Contains(got, "203.0.113.27") {
		t.Fatalf("ExitsOverview must never show the server IP as the egress IP:\n%s", got)
	}
	// The list itself shows local and node1.
	if !strings.Contains(got, "本机直出") || !strings.Contains(got, "node1") {
		t.Fatalf("ExitsOverview must list local and node1:\n%s", got)
	}
}

func TestFix11BotTestExit(t *testing.T) {
	ops, mgr, _ := fix11LiveOps(t)
	ctx := context.Background()
	got := ops.TestExit(ctx, "node1")
	if !strings.Contains(got, "连通") {
		t.Fatalf("TestExit(node1) = %q, want success", got)
	}
	mgr.SetSwitchVerifier(func(context.Context, *egress.Exit) error {
		return fmt.Errorf("node unreachable")
	})
	got = ops.TestExit(ctx, "node1")
	if !strings.Contains(got, "不通") {
		t.Fatalf("TestExit(dead node1) = %q, want a failure", got)
	}
}

func TestFix11BotCheckExitsEndToEnd(t *testing.T) {
	ops, mgr, _ := fix11LiveOps(t)
	ctx := context.Background()
	// Point the DIRECT probe at a local listener so the local
	// row is deterministic (no external network in tests).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	mgr.SetProbeRemote(ln.Addr().String())
	got := ops.CheckExits(ctx)
	if !strings.Contains(got, "node1") || !strings.Contains(got, "local") {
		t.Fatalf("CheckExits must list node1 and local:\n%s", got)
	}
	if !strings.Contains(got, "端到端") {
		t.Fatalf("CheckExits must be end to end:\n%s", got)
	}
}

func TestFix11BotDeleteExit(t *testing.T) {
	ops, mgr, reloads := fix11LiveOps(t)
	ctx := context.Background()
	// Deleting local is refused.
	if got := ops.DeleteExit(ctx, "local"); !strings.Contains(got, "不能删除") {
		t.Fatalf("DeleteExit(local) = %q, want a refusal", got)
	}
	// Switch to node1, then delete it: the default falls back
	// to local and the gateway is reloaded.
	if got := ops.SetExit(ctx, "node1"); !strings.Contains(got, "已切换到") {
		t.Fatalf("SetExit(node1) = %q", got)
	}
	n := len(*reloads)
	if got := ops.DeleteExit(ctx, "node1"); !strings.Contains(got, "已删除") || !strings.Contains(got, "回落本机直出") {
		t.Fatalf("DeleteExit(node1) = %q, want deletion + fallback to local", got)
	}
	if len(*reloads) != n+1 {
		t.Fatalf("reloads = %v, want a gateway reload after deleting the default", *reloads)
	}
	cur, err := mgr.ExitStore().CurrentExit()
	if err != nil {
		t.Fatal(err)
	}
	if cur != "local" {
		t.Fatalf("current exit after deleting the default = %q, want local", cur)
	}
}

func TestFix11BotExitDetail(t *testing.T) {
	ops, _, _ := fix11LiveOps(t)
	ctx := context.Background()
	got := ops.ExitDetail(ctx, "node1")
	if !strings.Contains(got, "shadowsocks") || !strings.Contains(got, "10.0.0.1:8388") {
		t.Fatalf("ExitDetail(node1) must show protocol and server:\n%s", got)
	}
	got = ops.ExitDetail(ctx, "local")
	if !strings.Contains(got, "本机直出") {
		t.Fatalf("ExitDetail(local) must describe the direct exit:\n%s", got)
	}
}
