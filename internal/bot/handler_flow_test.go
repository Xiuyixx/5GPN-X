package bot

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
)

type fakeTG struct {
	t      *testing.T
	paths  []string
	bodies []string
}

func newFakeTG(t *testing.T) (*fakeTG, *httptest.Server) {
	f := &fakeTG{t: t}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.paths = append(f.paths, r.URL.Path)
		f.bodies = append(f.bodies, string(b))
		if strings.HasSuffix(r.URL.Path, "/sendPhoto") {
			_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":77}}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/sendMessage") {
			_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":42}}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
	}))
	return f, ts
}

func (f *fakeTG) lastBody() string {
	if len(f.bodies) == 0 {
		return ""
	}
	return f.bodies[len(f.bodies)-1]
}

func (f *fakeTG) contains(sub string) bool {
	for _, b := range f.bodies {
		if strings.Contains(b, sub) {
			return true
		}
	}
	return false
}

func (f *fakeTG) called(pathSuffix string) bool {
	for _, p := range f.paths {
		if strings.HasSuffix(p, pathSuffix) {
			return true
		}
	}
	return false
}

func testHandler(t *testing.T, f *fakeTG, ts *httptest.Server, ops *Ops) *Handler {
	t.Helper()
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "us", Type: "ss"}, config.EgressConfig{Name: "jp", Type: "ss"})
	h := &Handler{
		Client:  NewTelegramClient("test"),
		Manager: manage.New(cfg, ""),
		Admins:  map[int64]bool{1: true},
		Ops:     ops,
		Sync:    true,
	}
	h.Client.BaseURL = ts.URL
	_ = f
	return h
}

func stubOps() *Ops {
	return &Ops{
		Status:         func(ctx context.Context) string { return "STATUS-CARD" },
		ExitsOverview:  func(ctx context.Context) string { return "🌐 当前出口：<b>local</b>" },
		ExitDetail:     func(ctx context.Context, name string) string { return "🌐 <b>" + name + "</b>" },
		SetExit:        func(ctx context.Context, name string) string { return "✅ 已切换到 <b>" + name + "</b>" },
		AddExits:       func(ctx context.Context, items []AddExitItem) string { return "批量添加完成：✅ 1，❌ 0" },
		DeleteExit:     func(ctx context.Context, name string) string { return "✅ 出口 <b>" + name + "</b> 已删除" },
		RenameExit:     func(ctx context.Context, oldName, newName string) string { return "✅ 出口已重命名" },
		CheckExits:     func(ctx context.Context) string { return "🩺 <b>出口节点连通性</b>" },
		ShowRules:      func(ctx context.Context) string { return "📋 <b>当前分流规则</b>" },
		ShowRuleSets:   func(ctx context.Context) string { return "📚 <b>当前规则集</b>" },
		RuleEntries:    func(ctx context.Context) []DelEntry { return nil },
		RuleSetEntries: func(ctx context.Context) []DelEntry { return nil },
		SetRules:       func(ctx context.Context, text string) string { return "✅ <b>分流规则已更新</b>（1 条）" },
		AddRule:        func(ctx context.Context, line string) string { return "✅ <b>分流规则已更新</b>（2 条）" },
		AddRuleSet:     func(ctx context.Context, source, target string) string { return "✅ <b>规则集已添加</b>" },
		DeleteRule: func(ctx context.Context, index int, token string) string {
			return "✅ <b>分流规则已更新</b>（0 条）"
		},
		DeleteRuleSet: func(ctx context.Context, index int, token string) string {
			return "✅ <b>分流规则已更新</b>（0 条）"
		},
		Apps: func(ctx context.Context) []manage.AppStatus {
			return []manage.AppStatus{
				{Key: "chatgpt", Name: "ChatGPT", Emoji: "🤖", EmojiID: "5861557411784957025", Egress: "DIRECT", EgressDisplay: "本机直出", Core: 6},
				{Key: "claude", Name: "Claude", Emoji: "✳️", EmojiID: "5872779796257184592", Egress: "", EgressDisplay: "跟随默认", Core: 4},
			}
		},
		App: func(ctx context.Context, key string) (manage.AppStatus, bool) {
			for _, st := range []manage.AppStatus{
				{Key: "chatgpt", Name: "ChatGPT", Emoji: "🤖", EmojiID: "5861557411784957025", Egress: "DIRECT", EgressDisplay: "本机直出", Core: 6},
				{Key: "claude", Name: "Claude", Emoji: "✳️", EmojiID: "5872779796257184592", Egress: "", EgressDisplay: "跟随默认", Core: 4},
			} {
				if st.Key == key {
					return st, true
				}
			}
			return manage.AppStatus{}, false
		},
		AppEgressChoices: func(ctx context.Context) [][2]string {
			return [][2]string{{"DIRECT", "本机直出"}, {"us", "us"}, {"jp", "jp"}}
		},
		CheckApp: func(ctx context.Context, key string) (manage.AppCheck, error) {
			return manage.AppCheck{Key: key, Egress: "DIRECT", EgressDisplay: "本机直出", Mismatches: []manage.AppDomainMismatch{
				{Domain: "chatgpt.com", Action: "block", Rule: "DOMAIN-SUFFIX,chatgpt.com,block", Expected: "DIRECT"},
			}}, nil
		},
		RuleProblems: func(ctx context.Context) (map[int]string, error) {
			return map[int]string{}, nil
		},
		LegacyRuleLines: func(ctx context.Context) []string { return nil },
		ExplainRule: func(ctx context.Context, sample string) (string, string, error) {
			return "DOMAIN-SUFFIX," + sample + ",direct", "由手机直连（不经网关），网站看到手机 IP", nil
		},
		DotStatus:    func(ctx context.Context) string { return "🛠️ <b>5GPN 管理</b>" },
		SetDotDomain: func(ctx context.Context, domain string) (string, string) { return "✅ <b>DoT 域名已更新</b>", "" },
		ForceSetDotDomain: func(ctx context.Context, domain string) (string, bool) {
			return "⚠️ <b>DoT 域名已强制更换</b>", true
		},
		SetDNS:          func(ctx context.Context, kind, text string) string { return "✅ <b>国际 DNS 已更新</b>" },
		RenewCert:       func(ctx context.Context) string { return "✅ <b>证书已续期</b>并重载网关" },
		RestartServices: func(ctx context.Context) string { return "✅ <b>服务已重启</b>" },
		DotDNSStatus:    func(ctx context.Context) string { return "🌐 <b>DNS 设置</b>" },
		CheckUpdate: func(ctx context.Context) (bool, string, string, error) {
			return true, "v1.3.1", "新版本说明", nil
		},
		ApplyUpdate: func(ctx context.Context, tag string) (string, error) {
			return "已更新到 " + tag, nil
		},
		UpdateRules: func(ctx context.Context) string { return "✅ <b>规则已更新</b>" },
		IOSURL: func(ctx context.Context) (string, bool) {
			return "http://dns.example.com:8111/ios-dot.mobileconfig", true
		},
		ExitNames:   func(ctx context.Context) []string { return []string{"local", "us", "jp"} },
		Targets:     func(ctx context.Context) []string { return []string{"us", "jp"} },
		CurrentExit: func(ctx context.Context) string { return "local" },
		ExitType:    func(ctx context.Context, name string) string { return "ss" },
		ExitIP:      func(ctx context.Context) string { return "1.2.3.4" },
	}
}

func msgUpdate(userID int64, text string) Update {
	return Update{Message: &Message{MessageID: 5, Chat: Chat{ID: 10}, From: User{ID: userID}, Text: text}}
}

func cbUpdate(userID int64, data string) Update {
	return Update{Callback: &CallbackQuery{ID: "cb1", From: User{ID: userID}, Data: data, Message: &Message{MessageID: 9, Chat: Chat{ID: 10}}}}
}

func TestHandlerIDWithoutAuth(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	if err := h.Handle(context.Background(), msgUpdate(99, "/id")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("你的 Telegram 数字 ID") || !f.contains("99") {
		t.Fatalf("bodies = %v", f.bodies)
	}
}

func TestHandlerNonAdminIsRefused(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	if err := h.Handle(context.Background(), msgUpdate(99, "/menu")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("⛔ 未授权") {
		t.Fatalf("non-admin message was not refused: %v", f.bodies)
	}
	if err := h.Handle(context.Background(), cbUpdate(99, "menu:main")); err != nil {
		t.Fatal(err)
	}
	if !f.called("/answerCallbackQuery") || !f.contains("⛔ 未授权") {
		t.Fatalf("non-admin callback was not refused: %v", f.bodies)
	}
}

func TestHandlerMenuAndUnknownCommands(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	if err := h.Handle(context.Background(), msgUpdate(1, "/menu")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("5GPN-X\\n选择一个操作") || !f.contains("act:status") {
		t.Fatalf("menu not rendered: %v", f.bodies)
	}
	f.bodies = nil
	if err := h.Handle(context.Background(), msgUpdate(1, "/bogus")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("未知命令。发送 /menu 打开操作面板。") {
		t.Fatalf("unknown command not handled: %v", f.bodies)
	}
}

func TestHandlerStatusCallback(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	if err := h.Handle(context.Background(), cbUpdate(1, "act:status")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("STATUS-CARD") || !f.contains("act:status_refresh") {
		t.Fatalf("status card not rendered: %v", f.bodies)
	}
}

func TestHandlerExitsMenuAndSetExit(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	if err := h.Handle(context.Background(), cbUpdate(1, "menu:exits")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("🌐 当前出口") || !f.contains("exit:us") || !f.contains("exits:check") {
		t.Fatalf("exits menu not rendered: %v", f.bodies)
	}
	f.bodies = nil
	if err := h.Handle(context.Background(), cbUpdate(1, "exit_set:us")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("已切换到") || !f.contains("exit_test:us") {
		t.Fatalf("set-exit not rendered: %v", f.bodies)
	}
}

func TestHandlerRulesShowAndLogs(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	if err := h.Handle(context.Background(), cbUpdate(1, "rules:show")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("当前分流规则") {
		t.Fatalf("rules not shown: %v", f.bodies)
	}
}

// TestHandlerLogsMenuNewArchitecture (M14 D26): the logs menu lists
// the gateway, one bridge instance per live exit, the iOS
// profile service and the Bot — never the retired units.
// TestHandlerCallbackWithoutMessageIsSilent (M14 D25): a callback
// with no attached message is answered silently — the old Go text
// "消息已失效" is gone (tgbot.py had no such string; expired and
// duplicate callbacks were answered with an empty text).
func TestHandlerCallbackWithoutMessageIsSilent(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	noMsg := Update{Callback: &CallbackQuery{ID: "cb9", From: User{ID: 1}, Data: "menu:main"}}
	if err := h.Handle(context.Background(), noMsg); err != nil {
		t.Fatal(err)
	}
	if !f.called("/answerCallbackQuery") {
		t.Fatalf("no callback answer sent: paths=%v", f.paths)
	}
	if f.contains("消息已失效") {
		t.Fatalf("expired callback still replies with user-visible text: %v", f.bodies)
	}
}

func TestHandlerUnknownCallback(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	if err := h.Handle(context.Background(), cbUpdate(1, "bogus:thing")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("未知操作。") || !f.contains("menu:main") {
		t.Fatalf("unknown callback not handled: %v", f.bodies)
	}
}

func TestHandlerAddExitFlow(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	ops := stubOps()
	h := testHandler(t, f, ts, ops)
	if err := h.Handle(context.Background(), cbUpdate(1, "exit_add")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("添加出口") || !f.contains("cancel:exits") {
		t.Fatalf("add-exit prompt not rendered: %v", f.bodies)
	}
	f.bodies, f.paths = nil, nil
	if err := h.Handle(context.Background(), msgUpdate(1, "ss://abc@1.2.3.4:8388#node1")); err != nil {
		t.Fatal(err)
	}
	if !f.called("/deleteMessage") {
		t.Fatal("credential message was not deleted")
	}
	if !f.contains("批量添加完成") {
		t.Fatalf("batch result not rendered: %v", f.bodies)
	}
}

func TestHandlerRuleAddFlow(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	ops := stubOps()
	var addedLine string
	ops.AddRule = func(ctx context.Context, line string) string {
		addedLine = line
		return "✅ <b>分流规则已更新</b>（2 条）"
	}
	h := testHandler(t, f, ts, ops)
	if err := h.Handle(context.Background(), cbUpdate(1, "rules:add")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("raddt:DOMAIN-SUFFIX") {
		t.Fatalf("rule type menu not rendered: %v", f.bodies)
	}
	if err := h.Handle(context.Background(), cbUpdate(1, "raddt:DOMAIN-SUFFIX")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("已选择类型") {
		t.Fatalf("rule value prompt not rendered: %v", f.bodies)
	}
	if err := h.Handle(context.Background(), msgUpdate(1, "example.com")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("raddo:us") {
		t.Fatalf("rule target buttons not rendered: %v", f.bodies)
	}
	if err := h.Handle(context.Background(), cbUpdate(1, "raddo:us")); err != nil {
		t.Fatal(err)
	}
	if addedLine != "DOMAIN-SUFFIX,example.com,us" {
		t.Fatalf("added line = %q", addedLine)
	}
	if !f.contains("分流规则已更新") {
		t.Fatalf("add-rule result not rendered: %v", f.bodies)
	}
}

// TestHandlerPolicyGone (fix13): the policy map is gone, so the
// old policy callbacks are unknown operations now — no "分类 →
// 出口" screen, no pol:/ps: handlers.
func TestHandlerPolicyGone(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	for _, data := range []string{"menu:policy", "pol:0", "ps:0:jp"} {
		f.bodies = nil
		if err := h.Handle(context.Background(), cbUpdate(1, data)); err != nil {
			t.Fatal(err)
		}
		if !f.contains("未知操作") {
			t.Fatalf("callback %q not rejected as unknown: %v", data, f.bodies)
		}
	}
}

// TestHandlerAppDetailAndCheck (fix13): the app detail comes from
// the live split state (DIRECT first, list-download warning, the
// proxy:DIRECT routing meaning, a 核对分流 button), and the check
// names the rule that stole a mismatching domain.
func TestHandlerAppDetailAndCheck(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	if err := h.Handle(context.Background(), cbUpdate(1, "apps")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("ChatGPT") || !f.contains("本机直出") {
		t.Fatalf("apps list not rendered from split state: %v", f.bodies)
	}
	f.bodies = nil
	if err := h.Handle(context.Background(), cbUpdate(1, "app:chatgpt")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ChatGPT", "清单未下载", "经网关、由网关本机直出，网站看到服务器 IP", "appcheck:chatgpt", "appset:chatgpt:DIRECT"} {
		if !f.contains(want) {
			t.Fatalf("app detail missing %q: %v", want, f.bodies)
		}
	}
	f.bodies = nil
	if err := h.Handle(context.Background(), cbUpdate(1, "appcheck:chatgpt")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"分流核对", "chatgpt.com", "DOMAIN-SUFFIX,chatgpt.com,block", "不走"} {
		if !f.contains(want) {
			t.Fatalf("app check missing %q: %v", want, f.bodies)
		}
	}
	// An unknown app falls back to the app list.
	f.bodies = nil
	if err := h.Handle(context.Background(), cbUpdate(1, "app:nope")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("应用已变化") {
		t.Fatalf("unknown app not handled: %v", f.bodies)
	}
}

func TestHandlerIOSFlow(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	if err := h.Handle(context.Background(), cbUpdate(1, "act:ios")); err != nil {
		t.Fatal(err)
	}
	if !f.called("/sendPhoto") {
		t.Fatalf("QR photo was not sent: paths=%v", f.paths)
	}
	if !f.called("/deleteMessage") {
		t.Fatal("source menu was not retired after QR delivery")
	}
	// Back from the QR photo restores the main menu.
	f.bodies, f.paths = nil, nil
	back := Update{Callback: &CallbackQuery{ID: "cb2", From: User{ID: 1}, Data: "ios_back:9",
		Message: &Message{MessageID: 77, Chat: Chat{ID: 10}}}}
	if err := h.Handle(context.Background(), back); err != nil {
		t.Fatal(err)
	}
	if !f.contains("5GPN-X\\n选择一个操作") {
		t.Fatalf("main menu not restored after ios_back: %v", f.bodies)
	}
}

func TestHandlerDotForceDomainFlow(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	ops := stubOps()
	ops.SetDotDomain = func(ctx context.Context, domain string) (string, string) {
		return "❌ <b>DoT 域名更新失败</b>", domain
	}
	h := testHandler(t, f, ts, ops)
	// No failed domain yet.
	if err := h.Handle(context.Background(), cbUpdate(1, "dot:force_domain")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("没有可强制更换的域名") {
		t.Fatalf("force-domain guard wrong: %v", f.bodies)
	}
	// Fail a domain change, then force it.
	if err := h.Handle(context.Background(), cbUpdate(1, "dot:domain")); err != nil {
		t.Fatal(err)
	}
	if err := h.Handle(context.Background(), msgUpdate(1, "dns.example.com")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("dot:force_domain") {
		t.Fatalf("force-domain button not offered after failure: %v", f.bodies)
	}
	f.bodies = nil
	if err := h.Handle(context.Background(), cbUpdate(1, "dot:force_domain")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("已强制更换") {
		t.Fatalf("force-domain result not rendered: %v", f.bodies)
	}
}

func TestHandlerCancelRules(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())
	if err := h.Handle(context.Background(), cbUpdate(1, "rules:add_manual")); err != nil {
		t.Fatal(err)
	}
	if err := h.Handle(context.Background(), cbUpdate(1, "cancel:rules")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("分流管理") {
		t.Fatalf("cancel did not return to rules menu: %v", f.bodies)
	}
	// The pending flow must be gone: a stray message is now unknown-command.
	f.bodies = nil
	if err := h.Handle(context.Background(), msgUpdate(1, "DOMAIN-SUFFIX,x.com,us")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("未知命令") {
		t.Fatalf("pending flow survived cancel: %v", f.bodies)
	}
}

func TestTelegramClientSendsHTML(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	c := NewTelegramClient("test")
	c.BaseURL = ts.URL
	if err := c.SendMessage(context.Background(), 10, "hi", Screen{}); err != nil {
		t.Fatal(err)
	}
	var params map[string]any
	if err := json.Unmarshal([]byte(f.bodies[0]), &params); err != nil {
		t.Fatal(err)
	}
	if params["parse_mode"] != "HTML" {
		t.Fatalf("parse_mode = %v", params["parse_mode"])
	}
}

// TestHandlerCheckUpdateFlow: the merged DNS entry (dot:dns) opens
// the DNS screen, and check-for-updates shows the new version with
// an apply button; applying it reports the result.
func TestHandlerCheckUpdateFlow(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	h := testHandler(t, f, ts, stubOps())

	// dot:dns opens the merged DNS screen (both upstreams, one entry).
	if err := h.Handle(context.Background(), cbUpdate(1, "dot:dns")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("DNS 设置") || !f.contains("dot:dns_remote") || !f.contains("dot:dns_local") {
		t.Fatalf("merged DNS screen missing: %v", f.bodies)
	}

	// act:check_update finds v1.3.1 and offers the apply button.
	f.bodies = nil
	if err := h.Handle(context.Background(), cbUpdate(1, "act:check_update")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("v1.3.1") || !f.contains("act:apply_update:v1.3.1") {
		t.Fatalf("check-update must offer v1.3.1: %v", f.bodies)
	}

	// act:apply_update:v1.3.1 applies it.
	f.bodies = nil
	if err := h.Handle(context.Background(), cbUpdate(1, "act:apply_update:v1.3.1")); err != nil {
		t.Fatal(err)
	}
	if !f.contains("已更新到 v1.3.1") {
		t.Fatalf("apply-update must report the new version: %v", f.bodies)
	}
}

// TestHandlerCheckUpdateUpgradesSingBoxWhenLatest: 5GPN-X is
// already current, but sing-box has a newer release. Tapping
// 检查更新 must upgrade sing-box too and report it, instead of
// just saying 已是最新版本 (the gap this fixes: the sing-box
// auto-upgrade used to run only inside Apply).
func TestHandlerCheckUpdateUpgradesSingBoxWhenLatest(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	ops := stubOps()
	ops.CheckUpdate = func(ctx context.Context) (bool, string, string, error) {
		return false, "", "", nil
	}
	upgraded := false
	ops.UpgradeSingBox = func(ctx context.Context) (string, error) {
		upgraded = true
		return "sing-box 已升到 1.14.9", nil
	}
	h := testHandler(t, f, ts, ops)
	if err := h.Handle(context.Background(), cbUpdate(1, "act:check_update")); err != nil {
		t.Fatal(err)
	}
	if !upgraded {
		t.Fatal("check-update must upgrade sing-box when 5GPN-X is already latest")
	}
	if !f.contains("已是最新版本") || !f.contains("sing-box 已升到 1.14.9") {
		t.Fatalf("check-update must report the sing-box upgrade: %v", f.bodies)
	}
}

// TestNotifyUpdateCompleteDeletesOldConsole is the 1.2.8 → 1.2.9
// regression test: after a self-update the new Bot sent the
// completion notice as a fresh message, so the stale "updating…"
// console text (and the previous notification, which is the
// console since 1.2.8) stayed in the chat. The notice must
// reanchor the console — delete the old panel, send the new one
// as the console.
func TestNotifyUpdateCompleteDeletesOldConsole(t *testing.T) {
	f, ts := newFakeTG(t)
	defer ts.Close()
	client := NewTelegramClient("test")
	client.BaseURL = ts.URL
	store := NewStateStore(filepath.Join(t.TempDir(), "tgbot-state.json"), "")
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	// The old Bot's console (the "updating…" message) was
	// persisted before it died.
	if err := store.SetConsole(123, 100); err != nil {
		t.Fatal(err)
	}
	h := &Handler{Client: client, Admins: map[int64]bool{123: true}, State: store, Sync: true}
	h.NotifyUpdateComplete(context.Background(), versionString())
	// The new notice carries the main menu and names the version.
	if !f.contains("已更新到 " + versionString()) {
		t.Fatalf("notice not sent: %v", f.bodies)
	}
	if !f.contains("📊 状态") {
		t.Fatalf("notice has no main menu keyboard: %v", f.bodies)
	}
	// The old console message is deleted.
	deleted := false
	for i, p := range f.paths {
		if strings.HasSuffix(p, "/deleteMessage") && strings.Contains(f.bodies[i], `"message_id":100`) {
			deleted = true
		}
	}
	if !deleted {
		t.Fatalf("old console (100) was not deleted: paths=%v bodies=%v", f.paths, f.bodies)
	}
	// The new notice becomes the console (persisted), so the next
	// restart can replace it too.
	if got := store.Console(); got[123] != 42 {
		t.Fatalf("console after notice = %v, want chat 123 -> 42 (the new message id)", got)
	}
}
