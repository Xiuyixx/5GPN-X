// Package bot contains the Go Telegram control surface.
//
// Every menu text, button label and callback_data string in this file is
// a verbatim port of lib/tgbot.py (main_menu, rules_menu, dot_menu,
// exits_menu, app_menu, policy_menu, rule_type_menu and friends). The
// golden tests in model_test.go compare them against the Python strings.
package bot

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/apps"
	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
)

type Button struct{ Text, Data, IconID string }
type Screen struct {
	Text string
	Rows [][]Button
}

// Service model for the route-ii architecture (REWRITE_PLAN.md §11,
// M14 D26).
//
// tgbot.py's SERVICES / RESTART_SERVICES / STATUS_ITEMS named the
// retired mosdns, sniproxy, wa-shim and quic-proxy units. Those four
// are gone: DNS, SNI/QUIC ingress and the WhatsApp hint handling all
// live inside 5gpn-go.service now, and each exit's traffic goes
// through one 5gpn-singbox@<exit>.service bridge instance. The
// verbatim port of the Python lists therefore ends here; the lists
// below are built for the new architecture instead.
//
// Fixed units:
//   - 5gpn-go.service — the gateway (DNS :853, ingress :80/:443,
//     in-process QUIC :443).
//   - 5gpn-ios-profile — the socket-activated iOS profile server
//     (:8111; the socket unit is 5gpn-ios-profile.socket).
//   - 5gpn-tgbot — this Bot itself.
//
// Dynamic units: one 5gpn-singbox@<exit>.service per exit with a
// bridge. Instance names are never hard-coded: callers pass the live
// exit list (manage.ExitStore.Names, via the LiveOps exitNames
// helper) and SingBoxServices derives the unit names from it, using
// the same naming rule as install.SingBoxUnitName (mirrored here so
// internal/bot does not import internal/install). "local" has no
// bridge (direct egress); every named exit does. There is no
// "smart" router bridge anymore: the single policy engine lives in
// the gateway, not in sing-box.
//
// Display split (all three derive from the same enumeration):
//   - Logs menu: every service (LogServices) — journalctl can tail
//     an inactive bridge's old logs, so all instances are listed.
//   - Status card: the gateway, the *current* exit's bridge only
//     (StatusItems) — every other bridge is stopped by design when
//     it is not current, so listing all of them would report ❌ for
//     healthy, merely inactive bridges.
//   - Restart: the gateway, the current exit's bridge and the iOS
//     socket (RestartServiceUnits). The Bot never restarts itself
//     (no 5gpn-tgbot here), for the same reason tgbot.py kept it out
//     of RESTART_SERVICES: restarting mid-callback would kill the
//     reply. (The CLI's service.Manager.RestartServices may restart
//     the Bot — from the CLI that is safe.)
const (
	// GatewayService is the main gateway runtime unit.
	GatewayService = "5gpn-go.service"
	// TgBotService is this Bot's own unit.
	TgBotService = "5gpn-tgbot.service"
	// IOSProfileService is the iOS profile service (socket-activated).
	IOSProfileService = "5gpn-ios-profile"
	// IOSProfileSocket is the iOS profile socket unit (:8111).
	IOSProfileSocket = "5gpn-ios-profile.socket"
)

// SingBoxServiceName returns the instantiated bridge unit for one
// exit — the same rule as install.SingBoxUnitName.
func SingBoxServiceName(exit string) string {
	return "5gpn-singbox@" + exit + ".service"
}

// IsBridgeExit reports whether an exit has a sing-box bridge
// instance: every named exit does; "local" (direct egress) does not.
func IsBridgeExit(name string) bool { return name != "" && name != "local" }

// BridgeExitNames returns the exit names that own a sing-box bridge:
// the given names (minus "local"), deduplicated, in first-seen
// order.
func BridgeExitNames(exitNames []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range exitNames {
		if IsBridgeExit(n) && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// SingBoxServices derives the bridge unit names for exitNames, in
// input order, deduplicated, skipping "local" (no bridge) and empty
// names.
func SingBoxServices(exitNames []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range exitNames {
		if IsBridgeExit(n) && !seen[n] {
			seen[n] = true
			out = append(out, SingBoxServiceName(n))
		}
	}
	return out
}

// LogServices is the full log-tail list for exitNames: the gateway,
// one bridge instance per bridge exit, the iOS profile service and
// the Bot itself.
func LogServices(exitNames []string) []string {
	out := []string{GatewayService}
	out = append(out, SingBoxServices(BridgeExitNames(exitNames))...)
	return append(out, IOSProfileService, TgBotService)
}

// StatusItems is the status-card service list: the gateway, the iOS
// profile socket and the Bot itself.
//
// NOTE (1.3.0): bridges are child processes of 5gpn-go (dataplane
// process manager), NOT 5gpn-singbox@<exit>.service units. The
// systemd template exists but 5gpn-go spawns the bridge itself, so
// the unit is always inactive and listing it here reports a false
// ❌. Bridge health is shown by the exit-health probe instead (see
// LiveOps exit health), which checks the live data path. Do NOT add
// SingBoxServiceName here.
func StatusItems(current string) [][2]string {
	return [][2]string{
		{GatewayService, "5gpn-go"},
		{IOSProfileSocket, "iOS 描述文件"},
		{TgBotService, "Telegram Bot"},
	}
}

// RestartServiceUnits is the restart list for the current exit: the
// gateway, the current exit's bridge (if any) and the iOS socket.
// The Bot itself is deliberately excluded (see the package note).
func RestartServiceUnits(current string) []string {
	units := []string{GatewayService}
	if IsBridgeExit(current) {
		units = append(units, SingBoxServiceName(current))
	}
	return append(units, IOSProfileSocket)
}

// IsLogService reports whether name is a service the Bot may tail:
// a fixed unit, or a 5gpn-singbox@<exit>.service instance whose exit
// name is valid. The check is allowlist-only — a callback-supplied
// name never reaches journalctl unvalidated.
func IsLogService(name string) bool {
	switch name {
	case GatewayService, IOSProfileService, TgBotService:
		return true
	}
	if strings.HasPrefix(name, "5gpn-singbox@") && strings.HasSuffix(name, ".service") {
		inst := strings.TrimSuffix(strings.TrimPrefix(name, "5gpn-singbox@"), ".service")
		return inst != "local" && ValidExitAddName(inst)
	}
	return false
}

// RuleTypes is tgbot.py RULE_TYPES, with the Chinese labels from
// RULE_TYPE_LABELS.
var RuleTypes = []string{"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "GEOSITE", "GEOIP", "IP-CIDR"}

var ruleTypeLabels = map[string]string{
	"DOMAIN":         "精确域名（DOMAIN）",
	"DOMAIN-SUFFIX":  "域名及子域名（DOMAIN-SUFFIX）",
	"DOMAIN-KEYWORD": "域名关键词（DOMAIN-KEYWORD）",
	"GEOSITE":        "网站分类（GEOSITE）",
	"GEOIP":          "IP 归属地（GEOIP）",
	"IP-CIDR":        "IP 网段（IP-CIDR）",
}

// BotCommands is tgbot.py BOT_COMMANDS (the Telegram quick-command menu).
var BotCommands = [][2]string{
	{"menu", "打开操作面板"},
	{"status", "查看运行状态"},
	{"exits", "出口管理（切换/添加/删除）"},
	{"rules", "分流管理"},
	{"id", "获取我的 Telegram ID"},
	// P8: new entries only — the five tgbot.py commands above are
	// untouched, in order.
	{"probe", "诊断目标连通性（逐层 trace）"},
	{"monitor", "健康监控设置"},
}

func MainMenuText() string { return "5GPN-X\n选择一个操作：" }

func MainMenu() Screen {
	return Screen{Text: MainMenuText(), Rows: [][]Button{
		{{Text: "📊 状态", Data: "act:status"}, {Text: "🌐 出口管理", Data: "menu:exits"}},
		{{Text: "📑 分流管理", Data: "menu:rules"}, {Text: "🛠️ 5GPN 管理", Data: "menu:dot"}},
		{{Text: "📱 iOS 二维码", Data: "act:ios"}},
	}}
}

func RulesMenuText() string {
	return "📑 <b>分流管理</b>：按域名把代理流量分到不同出口 / 直连 / 拒绝。"
}

func RulesMenu() Screen {
	return Screen{Text: RulesMenuText(), Rows: [][]Button{
		{{Text: "📋 规则列表", Data: "rules:show"}, {Text: "➕ 添加规则", Data: "rules:add"}},
		{{Text: "🗑 删除规则", Data: "menu:rules_del"}, {Text: "✏️ 规则设置", Data: "rules:set"}},
		{{Text: "📱 应用分流", Data: "apps"}},
		{{Text: "📚 规则集状态", Data: "rules:showrs"}, {Text: "➕ 添加规则集", Data: "rules:addset"}},
		{{Text: "🗑 删除规则集", Data: "menu:rulesets_del"}},
		{{Text: "🔄 更新规则", Data: "act:update_rules"}},
		{{Text: "« 返回", Data: "menu:main"}},
	}}
}

func DotMenu() Screen {
	return Screen{Rows: [][]Button{
		{{Text: "🌐 更改域名", Data: "dot:domain"}},
		{{Text: "🌍 更改国际 DNS", Data: "dot:dns_remote"}},
		{{Text: "🇨🇳 更改国内 DNS", Data: "dot:dns_local"}},
		{{Text: "🔄 续期证书", Data: "act:renew"}},
		{{Text: "♻️ 重启服务", Data: "act:restart"}, {Text: "📜 日志", Data: "menu:logs"}},
		{{Text: "« 返回", Data: "menu:main"}},
	}}
}

// ServicesMenu renders one button per log-tail service for the
// given live exit list (the new-architecture replacement for
// tgbot.py services_menu, which iterated the retired SERVICES).
func ServicesMenu(prefix string, exitNames []string) Screen {
	var rows [][]Button
	for _, s := range LogServices(exitNames) {
		rows = append(rows, []Button{{Text: s, Data: prefix + ":" + s}})
	}
	rows = append(rows, []Button{{Text: "« 返回", Data: "menu:dot"}})
	return Screen{Rows: rows}
}

func BackKB(target string) Screen {
	return Screen{Rows: [][]Button{{{Text: "« 返回", Data: target}}}}
}

func CancelKB(section string) Screen {
	return Screen{Rows: [][]Button{{{Text: "✖ 取消", Data: "cancel:" + section}}}}
}

func AddExitRetryKB() Screen {
	return Screen{Rows: [][]Button{
		{{Text: "➕ 重新添加", Data: "exit_add"}},
		{{Text: "« 返回", Data: "menu:exits"}},
	}}
}

func StatusKB() Screen {
	return Screen{Rows: [][]Button{
		{{Text: "🔄 刷新", Data: "act:status_refresh"}},
		// P8: new entries only — the refresh row above is the
		// tgbot.py status keyboard, unchanged.
		{{Text: "🩺 诊断", Data: "menu:probe"}, {Text: "💓 健康监控", Data: "menu:monitor"}},
		{{Text: "« 返回", Data: "menu:main"}},
	}}
}

// MonitorMenu renders the health-monitor settings screen (P8).
// after is the consecutive-failure threshold, cooldownMin the
// alert cooldown in minutes; disabled suppresses alerts only
// (sampling keeps running). Buttons that do not apply when the
// monitor is not wired are still shown — tapping one reports
// that explicitly instead of silently doing nothing.
func MonitorMenu(after, cooldownMin int, disabled bool) Screen {
	toggle := Button{Text: "🔕 关闭告警", Data: "mon:off"}
	if disabled {
		toggle = Button{Text: "🔔 开启告警", Data: "mon:on"}
	}
	return Screen{Rows: [][]Button{
		{{Text: "阈值 2 次", Data: "mon:thr:2"}, {Text: "阈值 3 次", Data: "mon:thr:3"}, {Text: "阈值 5 次", Data: "mon:thr:5"}},
		{{Text: "冷却 15 分钟", Data: "mon:cd:15"}, {Text: "冷却 30 分钟", Data: "mon:cd:30"}, {Text: "冷却 60 分钟", Data: "mon:cd:60"}},
		{toggle},
		{{Text: "« 返回", Data: "menu:main"}},
	}}
}

// MonitorStateText renders the current alert settings for the
// monitor screen. wired=false means the Bot process has no
// monitor attached (it lives in the gateway process): the values
// shown are the defaults, and edits will fail explicitly.
func MonitorStateText(after, cooldownMin int, disabled, wired bool) string {
	state := "开启"
	if disabled {
		state = "关闭（仅禁告警，采样继续）"
	}
	text := "💓 <b>健康监控设置</b>\n\n" +
		"告警阈值：连续 <b>" + strconv.Itoa(after) + "</b> 次探测失败\n" +
		"冷却期：<b>" + strconv.Itoa(cooldownMin) + "</b> 分钟\n" +
		"告警：<b>" + state + "</b>"
	if !wired {
		text += "\n\n⚠️ 当前 Bot 进程未接入健康监控（监控在网关进程内采样），此处显示的是已写入配置的值；修改后 Bot 会立即通知网关热重载（SIGHUP）应用。"
	}
	return text
}

func ForceDotDomainKB() Screen {
	return Screen{Rows: [][]Button{
		{{Text: "⚠️ 仍要强制更换域名", Data: "dot:force_domain"}},
		{{Text: "« 返回", Data: "menu:dot"}},
	}}
}

// ExitsMenu is tgbot.py exits_menu: two columns of exits (the
// default exit is marked ●), then add / check / back rows. The
// menu selects the default exit: the single engine always runs,
// so there is no mode to pick.
func ExitsMenu(names []string, current string) Screen {
	var rows [][]Button
	var row []Button
	for _, name := range names {
		label := name
		if name == "local" {
			label = "本机直出"
		}
		mark := "○"
		if name == current {
			mark = "●"
		}
		row = append(row, Button{Text: mark + " " + label, Data: "exit:" + name})
		if len(row) == 2 {
			rows = append(rows, row)
			row = nil
		}
	}
	if len(row) > 0 {
		rows = append(rows, row)
	}
	rows = append(rows, []Button{{Text: "添加出口", Data: "exit_add"}})
	rows = append(rows, []Button{{Text: "检查出口连通性", Data: "exits:check"}})
	rows = append(rows, []Button{{Text: "« 返回", Data: "menu:main"}})
	return Screen{Rows: rows}
}

// ExitsDelMenu / ExitsRenameMenu are tgbot.py exits_del_menu /
// exits_rename_menu.
func ExitsDelMenu(names []string) Screen {
	var rows [][]Button
	for _, name := range names {
		if name == "local" {
			continue
		}
		rows = append(rows, []Button{{Text: "🗑 " + name, Data: "exitdel:" + name}})
	}
	if len(rows) == 0 {
		rows = append(rows, []Button{{Text: "(没有可删除的出口)", Data: "menu:exits"}})
	}
	rows = append(rows, []Button{{Text: "« 返回", Data: "menu:exits"}})
	return Screen{Rows: rows}
}

func ExitsRenameMenu(names []string) Screen {
	var rows [][]Button
	for _, name := range names {
		if name == "local" {
			continue
		}
		rows = append(rows, []Button{{Text: "✏️ " + name, Data: "exitren:" + name}})
	}
	if len(rows) == 0 {
		rows = append(rows, []Button{{Text: "(没有可重命名的出口)", Data: "menu:exits"}})
	}
	rows = append(rows, []Button{{Text: "« 返回", Data: "menu:exits"}})
	return Screen{Rows: rows}
}

// ExitDetailMenu is tgbot.py exit_detail_menu. Local is a
// first-class entry (fix11): it gets "设为默认出口" when it is
// not the current default (the old code showed no buttons at
// all for local, so the user could never switch back), but no
// Test / Rename / Delete -- local has nothing to probe, rename
// or remove.
func ExitDetailMenu(name, current string) Screen {
	var rows [][]Button
	if name != current {
		rows = append(rows, []Button{{Text: "设为默认出口", Data: "exit_set:" + name}})
	}
	if name != "local" {
		rows = append(rows, []Button{
			{Text: "测试", Data: "exit_test:" + name},
			{Text: "改名", Data: "exit_rename:" + name},
		})
		rows = append(rows, []Button{{Text: "删除", Data: "exit_delete:" + name}})
	}
	rows = append(rows, []Button{{Text: "« 返回出口", Data: "menu:exits"}})
	return Screen{Rows: rows}
}

// ExitDeleteConfirmMenu is the delete confirmation (5gpn-next
// showEgressInfo: "若它是默认出口，自动回落本机直出").
func ExitDeleteConfirmMenu(name string) Screen {
	return Screen{Rows: [][]Button{
		{{Text: "确认删除", Data: "exit_delete_yes:" + name}},
		{{Text: "« 取消", Data: "exit:" + name}},
	}}
}

// EntryToken is tgbot.py _entry_token: sha256 of the rule line, first 10 hex.
func EntryToken(text string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(text)))
	return fmt.Sprintf("%x", sum)[:10]
}

// ShortButtonText is tgbot.py _short_button_text (48 chars, ellipsis).
func ShortButtonText(text string, limit int) string {
	text = strings.Join(strings.Fields(text), " ")
	if len([]rune(text)) <= limit {
		return text
	}
	return string([]rune(text)[:limit-1]) + "…"
}

// DelEntry is one deletable rule / rule-set row. Raw is the exact
// file line (used for token matching on delete); Label is the
// display text (shortened for rule-sets).
type DelEntry struct {
	Index int
	Label string
	Token string
	Raw   string
}

// RulesDelMenu is tgbot.py rules_del_menu (plain rules only).
func RulesDelMenu(entries []DelEntry) Screen {
	var rows [][]Button
	for _, e := range entries {
		rows = append(rows, []Button{{Text: "🗑 " + ShortButtonText(e.Label, 48), Data: fmt.Sprintf("ruledel:%d:%s", e.Index, e.Token)}})
	}
	if len(rows) == 0 {
		rows = append(rows, []Button{{Text: "（没有可删除的规则）", Data: "menu:rules"}})
	}
	rows = append(rows, []Button{{Text: "« 返回", Data: "menu:rules"}})
	return Screen{Rows: rows}
}

// RuleSetsDelMenu is tgbot.py rulesets_del_menu.
func RuleSetsDelMenu(entries []DelEntry) Screen {
	var rows [][]Button
	for _, e := range entries {
		rows = append(rows, []Button{{Text: "🗑 " + ShortButtonText(e.Label, 48), Data: fmt.Sprintf("rulesetdel:%d:%s", e.Index, e.Token)}})
	}
	if len(rows) == 0 {
		rows = append(rows, []Button{{Text: "（没有可删除的规则集）", Data: "menu:rules"}})
	}
	rows = append(rows, []Button{{Text: "« 返回", Data: "menu:rules"}})
	return Screen{Rows: rows}
}

// RuleTypeMenu is tgbot.py rule_type_menu.
func RuleTypeMenu() Screen {
	var rows [][]Button
	for _, value := range RuleTypes {
		rows = append(rows, []Button{{Text: ruleTypeLabels[value], Data: "raddt:" + value}})
	}
	rows = append(rows, []Button{{Text: "⌨️ 手工完整规则", Data: "rules:add_manual"}})
	rows = append(rows, []Button{{Text: "« 返回", Data: "menu:rules"}})
	return Screen{Rows: rows}
}

// RuleTargetButtons is tgbot.py _rule_target_buttons(prefix): exit
// targets in rows of 3, then direct / block, then back to rules:add.
func RuleTargetButtons(prefix string, targets []string) Screen {
	var rows [][]Button
	var row []Button
	for _, target := range targets {
		row = append(row, Button{Text: target, Data: prefix + ":" + target})
		if len(row) == 3 {
			rows = append(rows, row)
			row = nil
		}
	}
	if len(row) > 0 {
		rows = append(rows, row)
	}
	rows = append(rows, []Button{
		{Text: "🌍 直连", Data: prefix + ":direct"},
		{Text: "🚫 拒绝", Data: prefix + ":block"},
	})
	rows = append(rows, []Button{{Text: "« 返回", Data: "rules:add"}})
	return Screen{Rows: rows}
}

// AppStatuses derives the per-app split state from a bare config
// (the no-Manager fallback for the handler's Apps op): egress and
// core counts only — list-domain counts need a live engine, so they
// stay 0 here and the detail screen does not claim a list is
// downloaded.
func AppStatuses(cfg config.Config) []manage.AppStatus {
	out := make([]manage.AppStatus, 0, len(apps.All()))
	for _, a := range apps.All() {
		st := manage.AppStatus{
			Key: a.Key, Name: a.Name, Emoji: a.Emoji, EmojiID: a.IconID,
			Egress: cfg.Apps[a.Key], Core: len(a.Core),
		}
		st.EgressDisplay = AppEgressDisplay(cfg, st.Egress)
		out = append(out, st)
	}
	return out
}

// AppEgressDisplay renders one app egress the way the Manager does:
// "" is follow-default, DIRECT is 本机直出, a named exit shows its
// display name (or its name).
func AppEgressDisplay(cfg config.Config, egress string) string {
	switch egress {
	case "":
		return "跟随默认"
	case "DIRECT":
		return "本机直出"
	}
	for _, e := range cfg.Egress {
		if e.Name == egress {
			if e.DisplayName != "" {
				return e.DisplayName
			}
			return e.Name
		}
	}
	return egress
}

// AppEgressChoicesFromConfig is the no-Manager fallback for the
// AppEgressChoices op: DIRECT first, then the named exits.
func AppEgressChoicesFromConfig(cfg config.Config) [][2]string {
	out := [][2]string{{"DIRECT", "本机直出"}}
	for _, e := range cfg.Egress {
		if e.Name == "" || e.Name == "DIRECT" {
			continue
		}
		out = append(out, [2]string{e.Name, AppEgressDisplay(cfg, e.Name)})
	}
	return out
}

// AppEgressMeaning renders what an app egress means for the phone
// (the Manager.DescribeDecision wording for a proxy decision via
// that egress): proxy:DIRECT goes through the gateway and out
// direct, so the site sees the server IP — never a bare direct,
// which would hand the phone the real IP.
func AppEgressMeaning(egress, display string) string {
	if egress == "DIRECT" {
		return "经网关、由网关本机直出，网站看到服务器 IP"
	}
	if egress == "" {
		return "跟随默认出口"
	}
	return fmt.Sprintf("经网关、经出口 %s，网站看到出口 IP", display)
}

// AppMenuText renders the app-list header from split statuses
// (5gpn-next showApps): the apps set to a specific egress, or the
// hint when none is set.
func AppMenuText(cfg config.Config) string {
	return AppMenuTextFromStatuses(AppStatuses(cfg))
}

// AppMenuTextFromStatuses is AppMenuText over live AppStatus values.
func AppMenuTextFromStatuses(list []manage.AppStatus) string {
	var selected []string
	for _, st := range list {
		if st.Egress != "" {
			selected = append(selected, st.Name+" → "+st.EgressDisplay)
		}
	}
	if len(selected) > 0 {
		return "📱 <b>应用分流</b>\n\n<b>已单独设置</b>\n" + strings.Join(selected, "\n") + "\n\n选择应用进行设置。"
	}
	return "📱 <b>应用分流</b>\n\n<i>给常用应用单独选择出口；未设置时跟随默认出口。</i>\n\n选择应用进行设置。"
}

// AppsScreen renders the app list (5gpn-next showApps) with the
// app_menu_text header. Kept for existing callers.
func AppsScreen(cfg config.Config) Screen {
	return AppsScreenFromStatuses(AppStatuses(cfg))
}

// AppsScreenFromStatuses renders the app list from live AppStatus
// values: two columns, a set app's egress display appended to its
// label, then back to the rules menu.
func AppsScreenFromStatuses(list []manage.AppStatus) Screen {
	var rows [][]Button
	row := []Button{}
	for _, st := range list {
		label := st.Name
		if st.Egress != "" {
			label += " · " + truncateRunes(st.EgressDisplay, 6)
		}
		row = append(row, Button{Text: label, Data: "app:" + st.Key, IconID: st.EmojiID})
		if len(row) == 2 {
			rows = append(rows, row)
			row = nil
		}
	}
	if len(row) > 0 {
		rows = append(rows, row)
	}
	rows = append(rows, []Button{{Text: "« 返回分流", Data: "menu:rules"}})
	return Screen{Text: AppMenuTextFromStatuses(list), Rows: rows}
}

// AppDetailScreen renders one app's detail (5gpn-next showApp):
// current egress, list-domain + core counts (with a "清单未下载"
// warning when an egress is set but the list is genuinely not in
// the cache yet — the Bot loads the cache at startup (fix14), so
// a missing count means "not downloaded", not "never loaded"),
// the routing meaning of the egress, an optional notice line, the
// egress choices (DIRECT first) and — when an egress is set — a
// "核对分流" button.
func AppDetailScreen(st manage.AppStatus, choices [][2]string, notice string) Screen {
	var b strings.Builder
	b.WriteString("<b>" + st.Name + "</b>\n\n")
	if st.Egress == "" {
		b.WriteString("<b>当前出口</b>　跟随默认\n")
	} else {
		b.WriteString("<b>当前出口</b>　" + st.EgressDisplay + "\n")
		b.WriteString(AppEgressMeaning(st.Egress, st.EgressDisplay) + "\n")
		if st.ListDomains > 0 {
			fmt.Fprintf(&b, "域名　清单 <b>%d</b> 条 + 内置 %d 条\n", st.ListDomains, st.Core)
		} else {
			// Fix14: no "重选一次出口即可重试" — re-selecting was
			// never the fix (the Bot never loaded the cache at
			// all); the list fills in on its own once downloaded
			// and the next render shows the counts.
			fmt.Fprintf(&b, "⚠️ 清单未下载，先用内置 %d 个核心域名；下载后自动补齐\n", st.Core)
		}
	}
	if notice != "" {
		b.WriteString("\n" + notice + "\n")
	}
	b.WriteString("\n<i>为这个应用选择单独的出口；未设置时跟随默认出口。</i>")
	screen := AppTargetsMenu(st.Key, st.Egress, choices)
	screen.Text = b.String()
	return screen
}

// AppTargetsMenu renders the egress choices for one app. choices
// are the AppEgressChoices pairs (DIRECT first, then named exits);
// the follow-default choice is prepended here. The current choice
// is marked ●. Callback values are the egress names ("-" for
// follow-default, "DIRECT" for 本机直出).
func AppTargetsMenu(key, current string, choices [][2]string) Screen {
	all := append([][2]string{{"", "跟随默认"}}, choices...)
	var rows [][]Button
	var row []Button
	for _, c := range all {
		value, label := c[0], c[1]
		shown := label
		if value == current {
			shown = "● " + label
		}
		arg := value
		if arg == "" {
			arg = "-"
		}
		row = append(row, Button{Text: shown, Data: "appset:" + key + ":" + arg})
		if len(row) == 2 {
			rows = append(rows, row)
			row = nil
		}
	}
	if len(row) > 0 {
		rows = append(rows, row)
	}
	if current != "" {
		rows = append(rows, []Button{{Text: "🔍 核对分流", Data: "appcheck:" + key}})
	}
	rows = append(rows, []Button{{Text: "« 返回应用", Data: "apps"}})
	return Screen{Rows: rows}
}

// AppScreen renders one app's detail from a bare config (kept for
// existing callers; the handler uses AppDetailScreen with live
// statuses).
func AppScreen(cfg config.Config, key string) (Screen, error) {
	for _, st := range AppStatuses(cfg) {
		if st.Key == key {
			return AppDetailScreen(st, AppEgressChoicesFromConfig(cfg), ""), nil
		}
	}
	return Screen{}, fmt.Errorf("unknown application %q", key)
}

// ExitsScreen renders the exit list from config.Config (kept for
// existing callers; the handler uses ExitsMenu with live exit names).
// The mark is the default exit.
func ExitsScreen(cfg config.Config) Screen {
	def := cfg.DefaultExit
	if def == "" {
		def = config.DefaultExitForFinal(cfg.Final)
	}
	exits := append([]config.EgressConfig(nil), cfg.Egress...)
	sort.SliceStable(exits, func(i, j int) bool { return exits[i].Name < exits[j].Name })
	var rows [][]Button
	row := []Button{}
	for _, e := range exits {
		mark := "○"
		if e.Name == def || (e.Name == "DIRECT" && def == "local") {
			mark = "●"
		}
		row = append(row, Button{Text: mark + " " + e.Name, Data: "exit:" + e.Name})
		if len(row) == 2 {
			rows = append(rows, row)
			row = nil
		}
	}
	if len(row) > 0 {
		rows = append(rows, row)
	}
	return Screen{Text: "出口管理\n\n选择出口查看或切换。", Rows: rows}
}
