package bot

import (
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
)

func TestAppScreenKeepsSelectionModel(t *testing.T) {
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "WTT", Type: "socks5"})
	cfg.Apps["chatgpt"] = "DIRECT"
	s, err := AppScreen(cfg, "chatgpt")
	if err != nil {
		t.Fatal(err)
	}
	if s.Text == "" || len(s.Rows) == 0 {
		t.Fatal("empty screen")
	}
	found := false
	for _, row := range s.Rows {
		for _, b := range row {
			if b.Text == "● 本机直出" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("direct selection not marked")
	}
}

func TestAppsAndExitsUseTwoColumns(t *testing.T) {
	cfg := config.Default()
	cfg.Egress = append(cfg.Egress, config.EgressConfig{Name: "WTT", Type: "socks5"})
	if len(AppsScreen(cfg).Rows[0]) != 2 {
		t.Fatal("apps not two columns")
	}
	if len(ExitsScreen(cfg).Rows[0]) != 2 {
		t.Fatal("exits not two columns")
	}
}

func flatten(t *testing.T, s Screen) [][2]string {
	t.Helper()
	var out [][2]string
	for _, row := range s.Rows {
		for _, b := range row {
			out = append(out, [2]string{b.Text, b.Data})
		}
	}
	return out
}

func assertButtons(t *testing.T, s Screen, want [][2]string) {
	t.Helper()
	got := flatten(t, s)
	if len(got) != len(want) {
		t.Fatalf("got %d buttons %v, want %d %v", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("button %d: got %v want %v", i, got[i], want[i])
		}
	}
}

// TestMainMenuGolden compares the main menu verbatim with tgbot.py main_menu().
func TestMainMenuGolden(t *testing.T) {
	if MainMenuText() != "5GPN-X\n选择一个操作：" {
		t.Fatalf("main menu text = %q", MainMenuText())
	}
	assertButtons(t, MainMenu(), [][2]string{
		{"📊 状态", "act:status"}, {"🌐 出口管理", "menu:exits"},
		{"📑 分流管理", "menu:rules"}, {"🛠️ 5GPN 管理", "menu:dot"},
		{"📱 iOS 二维码", "act:ios"},
	})
}

// TestRulesMenuGolden compares the rules menu verbatim with tgbot.py rules_menu().
func TestRulesMenuGolden(t *testing.T) {
	assertButtons(t, RulesMenu(), [][2]string{
		{"📋 规则列表", "rules:show"}, {"➕ 添加规则", "rules:add"},
		{"🗑 删除规则", "menu:rules_del"}, {"✏️ 规则设置", "rules:set"},
		{"📱 应用分流", "apps"},
		{"📚 规则集状态", "rules:showrs"}, {"➕ 添加规则集", "rules:addset"},
		{"🗑 删除规则集", "menu:rulesets_del"},
		{"🔄 更新规则", "act:update_rules"},
		{"« 返回", "menu:main"},
	})
}

// TestDotMenuGolden compares the dot menu: the merged DNS entry
// (dot:dns) replaces the two separate DNS buttons, and the logs
// button is replaced by check-for-updates.
func TestDotMenuGolden(t *testing.T) {
	assertButtons(t, DotMenu(), [][2]string{
		{"🌐 更改域名", "dot:domain"},
		{"🌐 更改 DNS", "dot:dns"},
		{"🔄 续期证书", "act:renew"},
		{"♻️ 重启服务", "act:restart"}, {"🔄 检查更新", "act:check_update"},
		{"« 返回", "menu:main"},
	})
}

// TestDotDNSMenuGolden compares the merged DNS settings screen.
func TestDotDNSMenuGolden(t *testing.T) {
	assertButtons(t, DotDNSMenu(), [][2]string{
		{"🌍 更改国际 DNS", "dot:dns_remote"},
		{"🇨🇳 更改国内 DNS", "dot:dns_local"},
		{"« 返回", "menu:dot"},
	})
}

// TestExitsMenuGolden compares the exits menu verbatim with tgbot.py exits_menu().
func TestExitsMenuGolden(t *testing.T) {
	s := ExitsMenu([]string{"local", "us", "jp"}, "us")
	assertButtons(t, s, [][2]string{
		{"○ 本机直出", "exit:local"}, {"● us", "exit:us"},
		{"○ jp", "exit:jp"},
		{"添加出口", "exit_add"},
		{"检查出口连通性", "exits:check"},
		{"« 返回", "menu:main"},
	})
}

// TestStatusItemsGolden: the status card shows the gateway, the iOS
// socket and the Bot. Bridges are child processes of 5gpn-go in
// 1.3.0 (not 5gpn-singbox@<exit>.service units), so no bridge row
// is listed — bridge health is shown by the exit-health probe.
// (Updated: the old golden listed the bridge unit, which is always
// inactive under the child-process design and reported a false ❌.)
func TestStatusItemsGolden(t *testing.T) {
	want := [][2]string{
		{"5gpn-go.service", "5gpn-go"},
		{"5gpn-ios-profile.socket", "iOS 描述文件"},
		{"5gpn-tgbot.service", "Telegram Bot"},
	}
	for _, current := range []string{"us", "local"} {
		got := StatusItems(current)
		if len(got) != len(want) {
			t.Fatalf("StatusItems(%q) = %v, want %v", current, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("StatusItems(%q)[%d] = %v want %v", current, i, got[i], want[i])
			}
		}
	}
}

// TestRestartServiceUnitsGolden (M14 D26): gateway + current bridge +
// iOS socket; the Bot never restarts itself.
func TestRestartServiceUnitsGolden(t *testing.T) {
	want := []string{"5gpn-go.service", "5gpn-singbox@us.service", "5gpn-ios-profile.socket"}
	if got := RestartServiceUnits("us"); len(got) != len(want) {
		t.Fatalf("RestartServiceUnits(us) = %v, want %v", got, want)
	} else {
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("RestartServiceUnits(us)[%d] = %q want %q", i, got[i], want[i])
			}
		}
	}
	if got := RestartServiceUnits("local"); len(got) != 2 || got[1] != "5gpn-ios-profile.socket" {
		t.Fatalf("RestartServiceUnits(local) = %v", got)
	}
	for _, units := range [][]string{RestartServiceUnits("us"), RestartServiceUnits("local")} {
		for _, u := range units {
			if u == "5gpn-tgbot.service" || u == "mosdns" || u == "sniproxy" || u == "wa-shim" || u == "quic-proxy" {
				t.Fatalf("RestartServiceUnits must not contain %q: %v", u, units)
			}
		}
	}
}

// TestRuleTypeMenuGolden compares the rule-type menu with tgbot.py rule_type_menu().
func TestRuleTypeMenuGolden(t *testing.T) {
	assertButtons(t, RuleTypeMenu(), [][2]string{
		{"精确域名（DOMAIN）", "raddt:DOMAIN"},
		{"域名及子域名（DOMAIN-SUFFIX）", "raddt:DOMAIN-SUFFIX"},
		{"域名关键词（DOMAIN-KEYWORD）", "raddt:DOMAIN-KEYWORD"},
		{"网站分类（GEOSITE）", "raddt:GEOSITE"},
		{"IP 归属地（GEOIP）", "raddt:GEOIP"},
		{"IP 网段（IP-CIDR）", "raddt:IP-CIDR"},
		{"⌨️ 手工完整规则", "rules:add_manual"},
		{"« 返回", "menu:rules"},
	})
}

// TestAppMenuGolden compares the app menu with tgbot.py app_menu()
// (labels + custom-emoji icon ids + appset callbacks).
func TestAppMenuGolden(t *testing.T) {
	cfg := config.Default()
	s := AppsScreen(cfg)
	if len(s.Rows) != 8 { // 14 apps in 7 rows of 2 + back row
		t.Fatalf("app menu has %d rows", len(s.Rows))
	}
	first := s.Rows[0][0]
	if first.Text != "Google" || first.Data != "app:google" || first.IconID != "5855241013836127351" {
		t.Fatalf("first app button = %+v", first)
	}
	if got := s.Rows[len(s.Rows)-1][0]; got.Text != "« 返回分流" || got.Data != "menu:rules" {
		t.Fatalf("app menu back button = %+v", got)
	}
	if !containsString(s.Text, "给常用应用单独选择出口") {
		t.Fatalf("app menu text = %q", s.Text)
	}
	// Detail + targets for one app. fix13: choices are the
	// AppEgressChoices pairs (DIRECT first, then named exits);
	// DIRECT is the callback value for 本机直出, and a set app
	// also gets a "核对分流" button.
	detail, err := AppScreen(cfg, "netflix")
	if err != nil {
		t.Fatal(err)
	}
	if !containsString(detail.Text, "<b>Netflix</b>") || !containsString(detail.Text, "跟随默认") {
		t.Fatalf("app detail text = %q", detail.Text)
	}
	targets := AppTargetsMenu("netflix", "", [][2]string{{"DIRECT", "本机直出"}, {"us", "us"}})
	assertButtons(t, targets, [][2]string{
		{"● 跟随默认", "appset:netflix:-"}, {"本机直出", "appset:netflix:DIRECT"},
		{"us", "appset:netflix:us"},
		{"« 返回应用", "apps"},
	})
	set := AppTargetsMenu("netflix", "DIRECT", [][2]string{{"DIRECT", "本机直出"}, {"us", "us"}})
	found := false
	for _, row := range set.Rows {
		for _, b := range row {
			if b.Text == "🔍 核对分流" && b.Data == "appcheck:netflix" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("set app detail has no appcheck button")
	}
}

// A set app's button is just its name: the egress is already listed
// in the panel text above ("已单独设置 ChatGPT → 本机直出"), and
// appending it to the button makes the text overflow
// ("ChatGPT · 本机直…" — Telegram truncates the button).
func TestAppsScreenSetAppButtonIsJustTheName(t *testing.T) {
	list := []manage.AppStatus{
		{Key: "chatgpt", Name: "ChatGPT", EmojiID: "5861557411784957025", Egress: "DIRECT", EgressDisplay: "本机直出"},
		{Key: "google", Name: "Google", EmojiID: "5855241013836127351", Egress: "", EgressDisplay: "跟随默认"},
	}
	s := AppsScreenFromStatuses(list)
	if got := s.Rows[0][0]; got.Text != "ChatGPT" || got.Data != "app:chatgpt" {
		t.Fatalf("set app button = %+v, want Text=ChatGPT Data=app:chatgpt", got)
	}
	if got := s.Rows[0][1]; got.Text != "Google" || got.Data != "app:google" {
		t.Fatalf("unset app button = %+v, want Text=Google Data=app:google", got)
	}
	if !strings.Contains(s.Text, "ChatGPT → 本机直出") {
		t.Fatalf("panel text = %q, want it to still list the set app's egress", s.Text)
	}
}

// TestEntryTokenGolden: sha256 of the trimmed line, first 10 hex chars.
func TestEntryTokenGolden(t *testing.T) {
	tok := EntryToken("DOMAIN-SUFFIX,google.com,us")
	if len(tok) != 10 {
		t.Fatalf("token %q is not 10 chars", tok)
	}
	if tok != EntryToken("  DOMAIN-SUFFIX,google.com,us  ") {
		t.Fatal("token must ignore surrounding whitespace")
	}
	if tok == EntryToken("DOMAIN-SUFFIX,google.com,jp") {
		t.Fatal("different lines must have different tokens")
	}
}

func containsString(s, sub string) bool { return strings.Contains(s, sub) }
