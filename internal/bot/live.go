package bot

import (
	"context"
	"fmt"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/cert"
	"github.com/Xiuyixx/5GPN-X/internal/dns"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
	"github.com/Xiuyixx/5GPN-X/internal/service"
)

// LiveOpsOptions wires the live operations. Zero values mean the
// production defaults (rules.NewStore(), service.RealSystemctl{},
// journalctl for logs, /etc/mosdns, /opt/5gpn/etc, /opt/5gpn/www).
type LiveOpsOptions struct {
	Manager   *manage.Manager
	Rules     *rules.Store
	Systemctl service.Systemctl
	MosdnsDir string
	ConfDir   string
	WWWDir    string
	CertEmail string
	// ExitIP probes the egress IP; nil uses the Manager's
	// exit-aware probe (fix11, Manager.ExitIP: through the
	// current exit itself), falling back to ExitIPProbe when no
	// Manager is wired. The old default (a direct dial from the
	// Bot process) always returned the server IP even under a
	// proxy default, so it lied about the egress.
	ExitIP func(ctx context.Context) string
	// ReloadGateway signals the gateway process to pick up a
	// changed default exit (SIGHUP hot reload, fix11); nil uses
	// the production systemctl reload (falling back to a
	// restart), mirroring the CLI's reloadGatewayForExit.
	ReloadGateway func(ctx context.Context) error
}

func (o LiveOpsOptions) mosdnsDir() string {
	if o.MosdnsDir != "" {
		return o.MosdnsDir
	}
	return dns.DefaultMosdnsDir
}
func (o LiveOpsOptions) confDir() string {
	if o.ConfDir != "" {
		return o.ConfDir
	}
	return dns.DefaultConfDir
}
func (o LiveOpsOptions) wwwDir() string {
	if o.WWWDir != "" {
		return o.WWWDir
	}
	return DefaultWWWDir
}
func (o LiveOpsOptions) ctl() service.Systemctl {
	if o.Systemctl != nil {
		return o.Systemctl
	}
	return service.RealSystemctl{}
}
func (o LiveOpsOptions) rulesStore() *rules.Store {
	if o.Rules != nil {
		return o.Rules
	}
	return rules.NewStore()
}

// exitIPCache caches one probed egress IP per exit name (60s):
// the probe can start a temporary bridge, so opening the exit
// page repeatedly must not re-probe every time. The name is the
// key, so a switch invalidates the cache automatically.
type exitIPCache struct {
	mu   sync.Mutex
	name string
	ip   string
	at   time.Time
}

func (c *exitIPCache) get(ctx context.Context, name string, probe func(context.Context) string) string {
	c.mu.Lock()
	if c.name == name && time.Since(c.at) < 60*time.Second {
		ip := c.ip
		c.mu.Unlock()
		return ip
	}
	c.mu.Unlock()
	ip := probe(ctx)
	c.mu.Lock()
	c.name, c.ip, c.at = name, ip, time.Now()
	c.mu.Unlock()
	return ip
}

// liveExitPollInterval / liveExitPollTimeout bound how long the
// Bot waits for the gateway to publish its live exit after a
// switch (verifyLiveExit, 1.2.11). A reload normally lands in
// well under a second (bring up one bridge); 10s leaves ample
// room for a slow sing-box start without making a stuck switch
// hang the panel. Package vars so tests can shrink them.
//
// liveExitFreshnessTolerance is the slack in the freshness
// check: the gateway writes the file just after the reload is
// triggered, but a coarse file-mtime granularity can stamp it
// up to a second before the trigger instant, so a file written
// within this window of the trigger still counts as fresh. A
// file from an earlier switch (minutes ago) is still rejected.
var liveExitPollInterval = 200 * time.Millisecond
var liveExitPollTimeout = 10 * time.Second
var liveExitFreshnessTolerance = 2 * time.Second

// NewLiveOps builds the production Ops from the Go management APIs.
// No operation shells out to 5gpn-ctl or interpolates user input into
// a command: every operation maps to a fixed Go call, and names/domains
// are validated against the same allowlists as tgbot.py.
func NewLiveOps(opts LiveOpsOptions) *Ops {
	m := opts.Manager
	store := opts.rulesStore()
	if m != nil {
		// D21: rule changes made through the Bot refresh the
		// manager's live decision table in-process (Store.Apply),
		// so the gateway running beside this Bot sees them
		// without a restart.
		m.SetRulesStore(store)
	}
	ctl := opts.ctl()
	mosdnsDir, confDir, wwwDir := opts.mosdnsDir(), opts.confDir(), opts.wwwDir()

	readDomain := func() string {
		if d := readFileTrimmed(filepath.Join(mosdnsDir, ".domain")); d != "" {
			return d
		}
		return readFileTrimmed(filepath.Join(confDir, ".domain"))
	}
	readRemoteDNS := func() string {
		if r, _, err := dns.ReadUpstreamsFromConfig(filepath.Join(confDir, "5gpn-go.json")); err == nil {
			return strings.Join(r, " ")
		}
		if d := readFileTrimmed(filepath.Join(mosdnsDir, ".remote_dns")); d != "" {
			return d
		}
		return readFileTrimmed(filepath.Join(mosdnsDir, ".overseas_dns"))
	}
	readLocalDNS := func() string {
		if _, l, err := dns.ReadUpstreamsFromConfig(filepath.Join(confDir, "5gpn-go.json")); err == nil {
			return strings.Join(l, " ")
		}
		return readFileTrimmed(filepath.Join(mosdnsDir, ".local_dns"))
	}

	currentExit := func() string {
		if m != nil {
			if cur, err := m.ExitStore().CurrentExit(); err == nil && cur != "" {
				return cur
			}
		}
		return "local"
	}
	exitNames := func() []string {
		if m != nil {
			if names, err := m.ExitStore().Names(); err == nil {
				return names
			}
		}
		return []string{"local"}
	}
	targets := func() []string {
		var out []string
		for _, n := range exitNames() {
			if n != "local" {
				out = append(out, n)
			}
		}
		return out
	}
	exitType := func(name string) string {
		if m != nil {
			return m.ExitStore().TypeOf(name)
		}
		return ""
	}

	// exitIP probes the CURRENT default exit's real egress IP
	// (fix11, Manager.ExitIP: through the exit itself, never a
	// direct dial from the Bot process -- the old direct probe
	// always returned the server IP, even under a proxy
	// default). Bounded (a temp-bridge probe can take seconds)
	// and cached 60s per exit; "" means undetermined, never
	// silently the server IP.
	ipCache := &exitIPCache{}
	exitIP := func(ctx context.Context) string {
		probe := func(ctx context.Context) string {
			if opts.ExitIP != nil {
				return opts.ExitIP(ctx)
			}
			if m != nil {
				pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
				defer cancel()
				if ip, err := m.ExitIP(pctx); err == nil {
					return ip
				}
				return ""
			}
			return ExitIPProbe()
		}
		return ipCache.get(ctx, currentExit(), probe)
	}

	// reloadGateway signals the gateway process to pick up a
	// changed default exit (fix11): the Bot and the gateway are
	// separate processes, so a switch that only writes
	// current-exit leaves the gateway's data plane on the old
	// FINAL -- the 02:04 "switch has no effect" root cause.
	// Mirrors the CLI's reloadGatewayForExit (SIGHUP hot reload,
	// restart fallback; no-op when the gateway is not active).
	reloadGateway := func(ctx context.Context) error {
		if opts.ReloadGateway != nil {
			return opts.ReloadGateway(ctx)
		}
		if !service.IsActive(ctx, ctl, service.UnitGoRuntime) {
			return nil
		}
		if err := ctl.Reload(ctx, service.UnitGoRuntime); err != nil {
			reloadErr := err
			if err := ctl.Restart(ctx, service.UnitGoRuntime); err != nil {
				return fmt.Errorf("出口已切换，但网关热重载失败（%v）且重启 %s 失败：%w", reloadErr, service.UnitGoRuntime, err)
			}
			// systemctl restart returning 0 only means the restart
			// was issued: verify the gateway actually came up
			// before reporting success, or the switch is announced
			// while the gateway is down.
			if !service.IsActive(ctx, ctl, service.UnitGoRuntime) {
				return fmt.Errorf("出口已切换，但网关热重载失败（%v）且重启 %s 后网关未启动", reloadErr, service.UnitGoRuntime)
			}
		}
		return nil
	}

	// verifyLiveExit polls the gateway-published live exit until
	// it equals name (1.2.11). The gateway writes the file in
	// Manager.Reload (after every SIGHUP reload, success or
	// failure) and at startup, so the file is the data plane's
	// actual exit -- unlike current-exit, which is only the
	// requested one. reloadGateway only proves SIGHUP was
	// delivered; a reload that failed inside the gateway (the
	// 1.2.10 root cause: missing bridge config, reload rolled
	// back to DIRECT while current-exit already said WTT) was
	// invisible, so the Bot announced "✅ 已切换" while the
	// data plane stayed on the old exit.
	//
	// since bounds the write: when requireFresh is set, the
	// file must have been written at or after since (a reload
	// just happened, so a stale file naming the same exit from
	// an earlier switch does not count). When requireFresh is
	// clear, the content alone is checked (no reload happened,
	// so the file may legitimately be old -- the gateway was
	// already on this exit). Returns nil on match, otherwise
	// an error naming the actual live exit when known.
	verifyLiveExit := func(ctx context.Context, name string, since time.Time, requireFresh bool) error {
		if m == nil {
			return fmt.Errorf("出口管理器未配置")
		}
		liveFile := m.ExitStore().Paths().LiveExitFile()
		deadline := time.Now().Add(liveExitPollTimeout)
		var last string
		var lastErr error
		for {
			live, err := m.ExitStore().LiveExit()
			if err == nil {
				last = live
				lastErr = nil
				if live == name {
					if !requireFresh {
						return nil
					}
					if fi, serr := os.Stat(liveFile); serr == nil && !fi.ModTime().Before(since.Add(-liveExitFreshnessTolerance)) {
						return nil
					}
					// Content matches but the file is stale:
					// the gateway has not re-published since
					// the reload yet -- keep waiting.
				}
			} else {
				lastErr = err
				last = ""
			}
			if time.Now().After(deadline) {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(liveExitPollInterval):
			}
		}
		switch {
		case last != "" && last != name:
			return fmt.Errorf("网关仍在用 %s，重载未生效", last)
		case last == name:
			return fmt.Errorf("网关未重新上报当前出口，无法确认切换是否生效")
		case lastErr != nil:
			return fmt.Errorf("网关未上报当前出口（live-exit 缺失），无法确认切换是否生效")
		default:
			return fmt.Errorf("网关未确认当前出口，无法确认切换是否生效")
		}
	}

	// switchSuccess renders the "switched" message for a
	// confirmed switch (the live exit was verified). Factored
	// out of SetExit so the early-return recovery path (a stale
	// gateway fixed by a forced reload) reports the same way
	// as the normal switch path.
	switchSuccess := func(ctx context.Context, name string) string {
		if name == "local" {
			return "✅ 已切回 <b>local</b>（本机直出）"
		}
		t := exitType(name)
		if t == "" {
			t = "未知协议"
		}
		ip := exitIP(ctx)
		tail := "\n⚠️ 出口 IP 未确定（探测失败，不一定代表不通）。如访问异常，用「🩺 检查出口连通性」确认节点。"
		if ip != "" {
			tail = "\n🌍 出口 IP：<code>" + html.EscapeString(ip) + "</code>"
		}
		return fmt.Sprintf("✅ 已切换到 <b>%s</b>（%s）%s", html.EscapeString(name), html.EscapeString(t), tail)
	}

	// fix12: the store's DNSUpdater hook (applies a just-written
	// user rule to the running gateway) was never assigned, so it
	// was always nil. Wire it to the same reload: store-level
	// domain changes (SetDomainTarget) then reach the gateway
	// instead of only refreshing this Bot process's table.
	store.DNSUpdater = func() error { return reloadGateway(context.Background()) }

	// exitEndpoint renders an exit's server endpoint for the
	// check list ("direct" for local).
	exitEndpoint := func(name string) string {
		if name == "local" {
			return "direct"
		}
		if m != nil {
			if exit, err := m.LoadExit(name); err == nil && exit.Server != "" {
				if exit.Port > 0 {
					return fmt.Sprintf("%s:%d", exit.Server, exit.Port)
				}
				return exit.Server
			}
		}
		return ""
	}

	// Read the rules file the way tgbot.py does: the file itself, not
	// the built-in defaults merged in by Store.effectiveLines.
	readRuleLines := func() []string {
		lines, err := rules.LoadFile(store.RulesPath)
		if err != nil {
			return nil
		}
		return lines
	}
	isCommentOrEmpty := func(line string) bool {
		t := strings.TrimSpace(line)
		return t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";")
	}
	isRuleSetLine := func(line string) bool {
		return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(line)), "RULE-SET,")
	}
	plainEntries := func() []DelEntry {
		var out []DelEntry
		for _, line := range readRuleLines() {
			t := strings.TrimSpace(line)
			if isCommentOrEmpty(line) || isRuleSetLine(line) {
				continue
			}
			out = append(out, DelEntry{Index: len(out), Label: t, Token: EntryToken(t), Raw: t})
		}
		return out
	}
	rulesetEntries := func() []DelEntry {
		var out []DelEntry
		for _, line := range readRuleLines() {
			t := strings.TrimSpace(line)
			if isCommentOrEmpty(line) || !isRuleSetLine(line) {
				continue
			}
			label := t
			if parts := strings.SplitN(t, ",", 3); len(parts) == 3 {
				source, target := strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2])
				name := source
				if u, err := url.Parse(source); err == nil {
					if base := filepath.Base(strings.TrimSuffix(u.Path, "/")); base != "" && base != "/" && base != "." {
						name = base
					} else if u.Host != "" {
						name = u.Host
					}
				}
				label = name + " → " + target
			}
			out = append(out, DelEntry{Index: len(out), Label: label, Token: EntryToken(t), Raw: t})
		}
		return out
	}
	countRules := func(lines []string) int {
		n := 0
		for _, line := range lines {
			if !isCommentOrEmpty(line) {
				n++
			}
		}
		return n
	}
	setRulesText := func(ctx context.Context, text string) string {
		text = strings.TrimSpace(text)
		var lines []string
		if text != "" {
			lines = strings.Split(text, "\n")
		}
		if err := store.SetRules(lines); err != nil {
			return "❌ <b>规则设置失败</b>\n" + html.EscapeString(Reason(err.Error(), 4))
		}
		// fix12: the store Regen above only refreshes this Bot
		// process's table; the gateway is a separate process and
		// picks the new rules up only on a reload (same
		// discipline as fix11's exit switch). Without it a rule
		// change looks saved but never routes.
		if err := reloadGateway(ctx); err != nil {
			return fmt.Sprintf("✅ <b>分流规则已更新</b>（%d 条）\n规则已校验并保存，但网关重载失败（%s），请稍后重试。", countRules(lines), html.EscapeString(Reason(err.Error(), 4)))
		}
		return fmt.Sprintf("✅ <b>分流规则已更新</b>（%d 条）\n规则已校验并发布；在 🌐 出口页选择目标出口即可生效。", countRules(lines))
	}
	deleteEntry := func(ctx context.Context, entries []DelEntry, index int, token, emptyText string, wantRuleSet bool) string {
		if len(entries) == 0 {
			return emptyText
		}
		if index < 0 || index >= len(entries) || entries[index].Token != token {
			return "规则列表已经变化，请返回后重新打开删除列表。"
		}
		lines := readRuleLines()
		kept := []string{}
		seen := -1
		dropped := false
		for _, line := range lines {
			t := strings.TrimSpace(line)
			if isCommentOrEmpty(line) || isRuleSetLine(line) != wantRuleSet {
				kept = append(kept, line)
				continue
			}
			seen++
			if seen == index && EntryToken(t) == token {
				dropped = true
				continue
			}
			kept = append(kept, line)
		}
		if !dropped {
			return "规则列表已经变化，请返回后重新打开删除列表。"
		}
		return setRulesText(ctx, strings.Join(kept, "\n"))
	}

	// Split/routing ops (fix13, 5gpn-next): the policy map is
	// gone, so the Bot reads the split state straight from the
	// Manager / rules store. These closures are shared by the Ops
	// fields below and by ShowRules, so the rules page flags the
	// same problems the ops report.
	ruleProblems := func(ctx context.Context) (map[int]string, error) {
		if m != nil {
			return m.RuleProblems()
		}
		return store.RuleProblems()
	}
	legacyRuleLines := func(ctx context.Context) []string {
		lines, err := store.LegacyLines()
		if err != nil {
			return nil
		}
		return lines
	}
	appsList := func(ctx context.Context) []manage.AppStatus {
		if m == nil {
			return nil
		}
		return m.Apps()
	}
	appStatus := func(ctx context.Context, key string) (manage.AppStatus, bool) {
		if m == nil {
			return manage.AppStatus{}, false
		}
		return m.App(key)
	}
	appEgressChoices := func(ctx context.Context) [][2]string {
		if m == nil {
			return [][2]string{{"DIRECT", "本机直出"}}
		}
		return m.AppEgressChoices()
	}
	checkApp := func(ctx context.Context, key string) (manage.AppCheck, error) {
		if m == nil {
			return manage.AppCheck{}, fmt.Errorf("应用核对未配置")
		}
		return m.CheckApp(key)
	}
	explainRule := func(ctx context.Context, sample string) (string, string, error) {
		if m == nil {
			return "", "", fmt.Errorf("规则解释未配置")
		}
		return m.ExplainRule(sample)
	}

	return &Ops{
		Status: func(ctx context.Context) string {
			lines := []string{"<b>📊 Proxy Gateway 状态</b>", ""}
			var down []string
			// Status items follow the new architecture (D26): the
			// gateway, the current exit's sing-box bridge (if any),
			// the iOS socket and the Bot — never the retired units.
			for _, item := range StatusItems(currentExit()) {
				unit, label := item[0], item[1]
				ok := ctl.Status(ctx, unit) == "active"
				if ok {
					lines = append(lines, "✅ "+html.EscapeString(label))
				} else {
					lines = append(lines, "❌ "+html.EscapeString(label))
					down = append(down, label)
				}
			}
			lines = append(lines, "")
			cur := currentExit()
			if cur == "local" {
				lines = append(lines, "🌐 默认出口：<b>local</b>（本机直出）")
			} else {
				t := exitType(cur)
				if t == "" {
					t = "未知协议"
				}
				lines = append(lines, fmt.Sprintf("🌐 默认出口：<b>%s</b>（%s）", html.EscapeString(cur), html.EscapeString(t)))
			}
			if domain := readDomain(); domain != "" {
				lines = append(lines, "🔗 域名：<code>"+html.EscapeString(domain)+"</code>")
			}
			if cs := readFileTrimmed(filepath.Join(mosdnsDir, ".cache_size")); cs != "" {
				if n, err := strconv.Atoi(cs); err == nil {
					prof := "标准"
					if n <= 50000 {
						prof = "低内存"
					}
					lines = append(lines, "💾 内存档："+prof)
				}
			}
			if len(down) > 0 {
				lines = append(lines, "", "⚠️ 异常："+html.EscapeString(strings.Join(down, "、"))+"（用 📜 日志查看）")
			}
			// tgbot.py op_status: metrics must never break the
			// status card — on failure append the failure line
			// (D27) instead of a degraded metrics block.
			if metrics, err := SystemMetrics(); err != nil {
				lines = append(lines, "", "（服务器指标获取失败："+html.EscapeString(err.Error())+"）")
			} else {
				lines = append(lines, "", metrics)
			}
			return strings.Join(lines, "\n")
		},

		ExitsOverview: func(ctx context.Context) string {
			cur := currentExit()
			desc := "本机直出"
			if cur != "local" {
				desc = exitType(cur)
				if desc == "" {
					desc = "未知协议"
				}
			}
			ip := exitIP(ctx)
			ipLine := "🌍 出口 IP：<i>未确定（探测失败，不代表不通）</i>"
			if ip != "" {
				ipLine = "🌍 出口 IP：<code>" + html.EscapeString(ip) + "</code>"
			}
			// 5gpn-next showEgress: every exit as a line with
			// ●/○ + type, local first. The buttons below are
			// the same list; the text carries the type the
			// buttons cannot.
			var list []string
			for _, n := range exitNames() {
				mark := "○"
				if n == cur {
					mark = "●"
				}
				if n == "local" {
					list = append(list, mark+" 本机直出")
					continue
				}
				t := exitType(n)
				if t == "" {
					t = "未知协议"
				}
				list = append(list, fmt.Sprintf("%s %s（%s）", mark, html.EscapeString(n), html.EscapeString(t)))
			}
			return fmt.Sprintf("🌐 默认出口：<b>%s</b>（%s）\n%s\n\n%s\n\n选择要切换到的出口，或添加/删除：",
				html.EscapeString(cur), html.EscapeString(desc), ipLine, strings.Join(list, "\n"))
		},

		ExitDetail: func(ctx context.Context, name string) string {
			if name == "local" {
				ip := ""
				if currentExit() == "local" {
					ip = exitIP(ctx)
				}
				ipLine := ""
				if ip != "" {
					ipLine = "\n🌍 出口 IP：<code>" + html.EscapeString(ip) + "</code>"
				}
				return "🌐 <b>本机直出</b>\n\n默认使用服务器公网出口，不经过远程节点。" + ipLine + "\n\n选择操作："
			}
			t := exitType(name)
			if t == "" {
				t = "未知协议"
			}
			server := ""
			if m != nil {
				if exit, err := m.LoadExit(name); err == nil && exit.Server != "" {
					if exit.Port > 0 {
						server = fmt.Sprintf("\n服务器：<code>%s:%d</code>", html.EscapeString(exit.Server), exit.Port)
					} else {
						server = "\n服务器：<code>" + html.EscapeString(exit.Server) + "</code>"
					}
				}
			}
			ipLine := ""
			if currentExit() == name {
				if ip := exitIP(ctx); ip != "" {
					ipLine = "\n🌍 出口 IP：<code>" + html.EscapeString(ip) + "</code>"
				}
			}
			return fmt.Sprintf("🌐 <b>%s</b>\n\n协议：<code>%s</code>%s%s\n\n选择操作：", html.EscapeString(name), html.EscapeString(t), server, ipLine)
		},

		SetExit: func(ctx context.Context, name string) string {
			if name == "smart" {
				return "❌ smart 模式已取消：规则分流始终启用，默认出口请选本机直出或一个命名出口。"
			}
			if !ValidExitName(name) {
				return "出口名无效。"
			}
			if m == nil {
				return "❌ <b>切换失败</b>\n出口管理器未配置。"
			}
			cur := currentExit()
			if name == cur {
				// Already the default on disk -- but the
				// gateway may be stale: a reload that failed
				// after an earlier switch left the data plane
				// on the old exit while current-exit already
				// named this one (1.2.10). Verify the live
				// exit before claiming nothing needs doing.
				if err := verifyLiveExit(ctx, name, time.Time{}, false); err == nil {
					label := html.EscapeString(name)
					if name == "local" {
						label = "本机直出"
					}
					return "✅ 已是默认出口：<b>" + label + "</b>，无需重复切换。"
				}
				// Stale gateway: the switch itself was a
				// no-op, so no reload fired. Force one and
				// check once more.
				since := time.Now()
				if rerr := reloadGateway(ctx); rerr != nil {
					return "❌ <b>切换已保存，但网关未重载</b>\n" + html.EscapeString(Reason(rerr.Error(), 4)) + "\n数据面仍在用旧出口；请稍后重试或检查网关服务。"
				}
				if verr := verifyLiveExit(ctx, name, since, true); verr != nil {
					return "❌ <b>切换未生效</b>\n" + html.EscapeString(Reason(verr.Error(), 4)) + "\n请稍后重试或检查网关服务。"
				}
				return switchSuccess(ctx, name)
			}
			// P8: the switch entry goes through SwitchEgress,
			// not the raw SetExit — a proxy exit is refused
			// when the domestic direct rules are not ready
			// (and when its bridge fails end-to-end
			// verification), with the refusal surfaced
			// explicitly instead of silently falling back.
			// fix11: the switch also has to reach the gateway
			// process. The Bot and the gateway are separate
			// processes, and the gateway only re-reads
			// current-exit on a SIGHUP reload -- without the
			// reload below, the switch writes the file but the
			// data plane keeps the old FINAL (the 02:04
			// "switch has no effect" root cause). The CLI
			// --set-exit already did this reload; the Bot
			// did not.
			changed, _, err := m.SwitchEgressFull(ctx, name)
			if err != nil {
				return "❌ <b>切换失败</b>\n" + html.EscapeString(Reason(err.Error(), 4))
			}
			var since time.Time
			if changed {
				since = time.Now()
				if err := reloadGateway(ctx); err != nil {
					return "❌ <b>切换已保存，但网关未重载</b>\n" + html.EscapeString(Reason(err.Error(), 4)) + "\n数据面仍在用旧出口；请稍后重试或检查网关服务。"
				}
			}
			// 1.2.11: SIGHUP delivered does not mean the reload
			// landed -- verify the gateway's published live
			// exit before announcing the switch, or the Bot
			// reports "✅ 已切换" while the data plane stays
			// on the old exit (1.2.10).
			if err := verifyLiveExit(ctx, name, since, changed); err != nil {
				if !changed {
					// The switch was a no-op (current-exit
					// already named this exit) but the
					// gateway is stale: force one reload
					// and check once more.
					since = time.Now()
					if rerr := reloadGateway(ctx); rerr != nil {
						return "❌ <b>切换已保存，但网关未重载</b>\n" + html.EscapeString(Reason(rerr.Error(), 4)) + "\n数据面仍在用旧出口；请稍后重试或检查网关服务。"
					}
					if verr := verifyLiveExit(ctx, name, since, true); verr != nil {
						return "❌ <b>切换未生效</b>\n" + html.EscapeString(Reason(verr.Error(), 4)) + "\n请稍后重试或检查网关服务。"
					}
				} else {
					return "❌ <b>切换未生效</b>\n" + html.EscapeString(Reason(err.Error(), 4)) + "\n请稍后重试或检查网关服务。"
				}
			}
			return switchSuccess(ctx, name)
		},

		AddExits: func(ctx context.Context, items []AddExitItem) string {
			if len(items) == 0 {
				return "没有可添加的出口。"
			}
			if m == nil {
				return "❌ <b>添加失败</b>\n出口管理器未配置。"
			}
			reserved := map[string]bool{}
			for _, n := range exitNames() {
				reserved[n] = true
			}
			assigned := AssignBatchNames(items, reserved)
			var results []string
			for _, item := range assigned {
				if item.FinalName == "" {
					results = append(results, fmt.Sprintf("❌ %d. <b>%s</b>：无法生成不冲突的名称", item.Index, html.EscapeString(item.Name)))
					continue
				}
				var info manage.ExitInfo
				var err error
				if item.IsWireGuard || (strings.Contains(item.Payload, "[Interface]") && strings.Contains(item.Payload, "[Peer]")) {
					info, err = m.AddExitWireGuard(item.FinalName, item.Payload)
				} else {
					info, err = m.AddExitURI(item.FinalName, item.Payload)
				}
				if err != nil {
					// Surface the actual reason (parse/validation
					// errors never contain the URI or credentials,
					// so this is safe to show): the old bare
					// "check service logs" left failures
					// undiagnosable — the bot logs nowhere the
					// user can read.
					results = append(results, fmt.Sprintf("❌ %d. <b>%s</b>：添加失败：%s", item.Index, html.EscapeString(item.FinalName), html.EscapeString(Reason(err.Error(), 4))))
					continue
				}
				// The stored name is authoritative: the Manager
				// sanitizes/auto-generates, so it can differ
				// from FinalName when the remark needed it.
				stored := info.Name
				if stored == "" {
					stored = item.FinalName
				}
				if stored != item.Name {
					results = append(results, fmt.Sprintf("✅ %d. <b>%s</b>（由 %s 自动去重）", item.Index, html.EscapeString(stored), html.EscapeString(item.Name)))
				} else {
					results = append(results, fmt.Sprintf("✅ %d. <b>%s</b>", item.Index, html.EscapeString(stored)))
				}
				reserved[stored] = true
			}
			okCount, failCount := 0, 0
			for _, r := range results {
				if strings.HasPrefix(r, "✅") {
					okCount++
				} else {
					failCount++
				}
			}
			return fmt.Sprintf("批量添加完成：✅ %d，❌ %d\n%s", okCount, failCount, strings.Join(results, "\n"))
		},

		DeleteExit: func(ctx context.Context, name string) string {
			if !ValidExitAddName(name) || name == "local" || name == "smart" {
				return "出口名无效（不能删除 local/smart）。"
			}
			if m == nil {
				return "❌ <b>删除失败</b>\n出口管理器未配置。"
			}
			// Deleting the default exit falls back to local
			// (5gpn-next RemoveEgress); the gateway must be
			// reloaded so the fallback (and the removed
			// bridge) actually take effect in the data plane.
			wasCurrent := currentExit() == name
			if err := m.DeleteExit(ctx, name); err != nil {
				return "❌ <b>删除失败</b>\n" + html.EscapeString(Reason(err.Error(), 4))
			}
			if wasCurrent {
				if err := reloadGateway(ctx); err != nil {
					return "✅ 出口 <b>" + html.EscapeString(name) + "</b> 已删除，已回落本机直出，但网关未重载：\n" + html.EscapeString(Reason(err.Error(), 4))
				}
				return "✅ 出口 <b>" + html.EscapeString(name) + "</b> 已删除，已自动回落本机直出"
			}
			return "✅ 出口 <b>" + html.EscapeString(name) + "</b> 已删除"
		},

		RenameExit: func(ctx context.Context, oldName, newName string) string {
			if !ValidExitAddName(oldName) || oldName == "local" || oldName == "smart" {
				return "原出口名无效。"
			}
			if !ValidExitAddName(newName) || newName == "local" || newName == "smart" {
				return "新出口名无效（需 1-16 位字母/数字/中文/_/-，且不能为 local/smart）。"
			}
			if oldName == newName {
				return "新旧名称相同，无需重命名。"
			}
			if m == nil {
				return "❌ <b>重命名失败</b>\n出口管理器未配置。"
			}
			// A rename of the current exit renames current-exit
			// with it; reload so the gateway re-reads the new
			// name (its bridge is adopted by name).
			wasCurrent := currentExit() == oldName
			if err := m.RenameExit(ctx, oldName, newName); err != nil {
				return "❌ <b>重命名失败</b>\n" + html.EscapeString(Reason(err.Error(), 4))
			}
			if wasCurrent {
				if err := reloadGateway(ctx); err != nil {
					return "✅ 出口 <b>" + html.EscapeString(oldName) + "</b> 已重命名为 <b>" + html.EscapeString(newName) + "</b>，但网关未重载：\n" + html.EscapeString(Reason(err.Error(), 4))
				}
			}
			return "✅ 出口 <b>" + html.EscapeString(oldName) + "</b> 已重命名为 <b>" + html.EscapeString(newName) + "</b>"
		},

		// CheckExits probes every exit END TO END (fix11): the
		// old endpoint-only check (a TCP connect to the node)
		// could report a dead node as up -- a node that
		// accepts TCP but carries no traffic. TestEgress runs
		// a real GET /generate_204 through the exit's bridge
		// (a temporary bridge in the Bot process) and reports
		// latency, or the real failure reason. Local is
		// probed as a direct dial.
		CheckExits: func(ctx context.Context) string {
			if m == nil {
				return "（没有可检查的出口）"
			}
			var rows [][3]string
			for _, name := range exitNames() {
				d, err := m.TestEgress(ctx, name)
				if err != nil {
					rows = append(rows, [3]string{name, exitEndpoint(name), "DOWN"})
					continue
				}
				rows = append(rows, [3]string{name, exitEndpoint(name), fmt.Sprintf("UP %s", d.Round(time.Millisecond))})
			}
			if len(rows) == 0 {
				return "（没有可检查的出口）"
			}
			return FormatCheckResults(rows)
		},

		// TestExit probes ONE exit end to end (the detail
		// page's "测试" button): same proof as CheckExits,
		// with the latency or the real failure reason.
		TestExit: func(ctx context.Context, name string) string {
			if m == nil {
				return "❌ <b>测试失败</b>\n出口管理器未配置。"
			}
			d, err := m.TestEgress(ctx, name)
			if err != nil {
				return "❌ <b>" + html.EscapeString(name) + " 不通</b>\n" + html.EscapeString(Reason(err.Error(), 4)) + "\n请先用「🩺 检查出口连通性」排查。"
			}
			return "✅ <b>" + html.EscapeString(name) + "</b> 连通，延迟 " + d.Round(time.Millisecond).String()
		},

		ReloadGateway: reloadGateway,

		ShowRules: func(ctx context.Context) string {
			// fix13 (5gpn-next showRulesNote): the order note,
			// the apps set to a specific egress, the first 10
			// custom rules (a problem line flagged in place, by
			// 1-based file line number), and a hint when legacy
			// category lines remain in the file.
			type ruleEntry struct {
				fileLine int
				text     string
			}
			var entries []ruleEntry
			for i, line := range readRuleLines() {
				if isCommentOrEmpty(line) {
					continue
				}
				entries = append(entries, ruleEntry{fileLine: i + 1, text: strings.TrimSpace(line)})
			}
			problems, _ := ruleProblems(ctx)
			legacy := legacyRuleLines(ctx)
			var head []string
			head = append(head, fmt.Sprintf("📋 <b>当前分流规则</b>（%d 条）", len(entries)))
			head = append(head, "<i>自定义规则 → 应用分流 → 国内直连 → 默认出口，命中即停。</i>")
			var appLines []string
			for _, st := range appsList(ctx) {
				if st.Egress != "" {
					appLines = append(appLines, fmt.Sprintf("%s → <b>%s</b>", html.EscapeString(st.Name), html.EscapeString(st.EgressDisplay)))
				}
			}
			if len(appLines) == 0 {
				head = append(head, "应用：全部跟随默认出口")
			} else {
				head = append(head, "应用："+strings.Join(appLines, "、"))
			}
			if len(entries) == 0 {
				return strings.Join(head, "\n") + "\n（还没有分流规则）\n用「✏️ 规则设置」粘贴一份，或「➕ 添加规则」逐条添加。"
			}
			var body []string
			for i, e := range entries {
				if i >= 10 {
					body = append(body, fmt.Sprintf("… 另有 %d 条", len(entries)-10))
					break
				}
				body = append(body, fmt.Sprintf("%d. %s", i+1, e.text))
				if p, bad := problems[e.fileLine]; bad {
					body = append(body, fmt.Sprintf("　⚠️ 不生效：%s", html.EscapeString(p)))
				}
			}
			out := strings.Join(head, "\n") + "\n<pre>" + html.EscapeString(strings.Join(body, "\n")) + "</pre>"
			if len(legacy) > 0 {
				out += fmt.Sprintf("\n\n⚠️ 有 %d 条规则仍用旧分类写法（已按默认出口处理），请改写为 direct / block / proxy / proxy:&lt;出口&gt;。", len(legacy))
				shown := legacy
				if len(shown) > 3 {
					shown = shown[:3]
				}
				for _, l := range shown {
					out += "\n<code>" + html.EscapeString(strings.TrimSpace(l)) + "</code>"
				}
			}
			return out
		},

		ShowRuleSets: func(ctx context.Context) string {
			entries := rulesetEntries()
			if len(entries) == 0 {
				return "（还没有规则集）\n用「➕ 添加规则集」添加远程或本地规则集。"
			}
			var body []string
			for i, e := range entries {
				body = append(body, fmt.Sprintf("%d. %s → <b>%s</b>", i+1, html.EscapeString(shortRulesetURL(e)), html.EscapeString(rulesetTarget(e))))
			}
			return fmt.Sprintf("📚 <b>当前规则集</b>（%d 个）：\n%s", len(entries), strings.Join(body, "\n"))
		},

		SetRules: func(ctx context.Context, text string) string { return setRulesText(ctx, text) },

		AddRule: func(ctx context.Context, line string) string {
			line = strings.TrimSpace(line)
			if line == "" {
				return "规则不能为空。"
			}
			lines := readRuleLines()
			// tgbot.py appends to the end of the file, but the Go
			// rule table requires FINAL to stay last; insert before
			// a trailing FINAL line instead so the add can validate.
			insertAt := len(lines)
			for i, l := range lines {
				if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(l)), "FINAL,") {
					insertAt = i
					break
				}
			}
			lines = append(lines, "")
			copy(lines[insertAt+1:], lines[insertAt:])
			lines[insertAt] = line
			result := setRulesText(ctx, strings.Join(lines, "\n"))
			if !strings.HasPrefix(result, "✅") {
				return result
			}
			// fix13: show what the added rule actually does —
			// match its sample domain against the live engine
			// and report the rule that matched plus its effect
			// (5gpn-next AddRule returns the rule effect). Best
			// effort: without a Manager, or for a rule with no
			// sample domain, the add result stands on its own.
			if sample := ruleSampleDomain(line); sample != "" {
				if rule, effect, err := explainRule(ctx, sample); err == nil {
					result += fmt.Sprintf("\n\n命中示例：<code>%s</code>\n规则：<code>%s</code>\n效果：%s",
						html.EscapeString(sample), html.EscapeString(rule), html.EscapeString(effect))
				}
			}
			return result
		},

		AddRuleSet: func(ctx context.Context, source, target string) string {
			if err := store.AddRuleSet(source, target); err != nil {
				return "❌ <b>规则集添加失败</b>\n" + html.EscapeString(Reason(err.Error(), 4))
			}
			// fix12: the gateway is a separate process; signal it
			// to pick up the new rule set (see setRulesText).
			if err := reloadGateway(ctx); err != nil {
				return "✅ <b>规则集已添加</b>\n<code>" + html.EscapeString(source) + "</code> → <b>" + html.EscapeString(target) + "</b>\n\n⚠️ 但网关重载失败（" + html.EscapeString(Reason(err.Error(), 4)) + "），规则集尚未生效，请稍后重试。"
			}
			return "✅ <b>规则集已添加</b>\n<code>" + html.EscapeString(source) + "</code> → <b>" + html.EscapeString(target) + "</b>"
		},

		DeleteRule: func(ctx context.Context, index int, token string) string {
			return deleteEntry(ctx, plainEntries(), index, token, "当前没有规则可删除。", false)
		},
		DeleteRuleSet: func(ctx context.Context, index int, token string) string {
			return deleteEntry(ctx, rulesetEntries(), index, token, "当前没有规则集可删除。", true)
		},
		RuleEntries: func(ctx context.Context) []DelEntry { return plainEntries() },
		RuleSetEntries: func(ctx context.Context) []DelEntry {
			return rulesetEntries()
		},

		Apps:             appsList,
		App:              appStatus,
		AppEgressChoices: appEgressChoices,
		CheckApp:         checkApp,
		RuleProblems:     ruleProblems,
		LegacyRuleLines:  legacyRuleLines,
		ExplainRule:      explainRule,

		DotStatus: func(ctx context.Context) string {
			domain := readDomain()
			if domain == "" {
				domain = "未设置"
			}
			remote := readRemoteDNS()
			if remote == "" {
				remote = "?"
			}
			local := readLocalDNS()
			if local == "" {
				local = "?"
			}
			return strings.Join([]string{
				"🛠️ <b>5GPN 管理</b>",
				"当前域名：<code>" + html.EscapeString(domain) + "</code>",
				"国际 DNS：<code>" + html.EscapeString(remote) + "</code>",
				"国内 DNS：<code>" + html.EscapeString(local) + "</code>",
				CertStatusLine(filepath.Join(mosdnsDir, "certs", "fullchain.pem")),
			}, "\n")
		},

		// DotDNSStatus is the merged DNS settings screen: the
		// current international + domestic upstreams, changed
		// by the two buttons below it (dot:dns_remote /
		// dot:dns_local).
		DotDNSStatus: func(ctx context.Context) string {
			remote := readRemoteDNS()
			if remote == "" {
				remote = "?"
			}
			local := readLocalDNS()
			if local == "" {
				local = "?"
			}
			return strings.Join([]string{
				"🌐 <b>DNS 设置</b>",
				"国际 DNS：<code>" + html.EscapeString(remote) + "</code>",
				"国内 DNS：<code>" + html.EscapeString(local) + "</code>",
			}, "\n")
		},

		// CheckUpdate / ApplyUpdate are the self-update flow:
		// CheckUpdate asks GitHub for the latest release and
		// compares it with the running version; ApplyUpdate
		// downloads, verifies, swaps the binaries, restarts
		// the gateway and the Bot, and rolls back on a failed
		// health check. The Bot restarts to the new binary, so
		// the next update can be applied from the Bot too.
		CheckUpdate: func(ctx context.Context) (bool, string, string, error) {
			if m == nil {
				return false, "", "", fmt.Errorf("出口管理器未配置")
			}
			has, rel, err := m.CheckUpdate(ctx)
			if err != nil {
				return false, "", "", err
			}
			if rel == nil {
				return has, "", "", nil
			}
			return has, rel.Tag, rel.Notes, nil
		},

		ApplyUpdate: func(ctx context.Context, tag string) (string, error) {
			if m == nil {
				return "", fmt.Errorf("出口管理器未配置")
			}
			return m.ApplyUpdate(ctx, tag)
		},

		SetDotDomain: func(ctx context.Context, domain string) (string, string) {
			domain = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
			if !ValidDomain(domain) {
				return "域名格式无效。请发送类似 <code>dns.example.com</code> 的完整域名。", ""
			}
			certIssuer := func(d string) error {
				return cert.New(cert.Config{Domain: d, Email: opts.CertEmail}).Install(ctx)
			}
			err := dns.SetDoTDomain(dns.DoTDomainOptions{ConfDir: confDir, MosdnsDir: mosdnsDir, Domain: domain, CertIssuer: certIssuer})
			if err != nil {
				text := "❌ <b>DoT 域名更新失败</b>\n" + html.EscapeString(Reason(err.Error(), 4)) + "\n\n" +
					"如果你确认域名已经解析到本机，也可以强制更换域名。\n" +
					"注意：强制更换会跳过本次证书签发，DoT 客户端可能因为证书不匹配暂时无法连接；修好 80 端口/certbot 问题后请再点续期证书。"
				return text, domain
			}
			return "✅ <b>DoT 域名已更新</b>\n当前域名：<code>" + html.EscapeString(domain) + "</code>\n证书已签发并重载网关。iOS 用户请重新生成二维码。", ""
		},

		ForceSetDotDomain: func(ctx context.Context, domain string) (string, bool) {
			domain = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
			if !ValidDomain(domain) {
				return "域名格式无效。", false
			}
			if err := dns.ForceSetDoTDomain(dns.DoTDomainOptions{ConfDir: confDir, MosdnsDir: mosdnsDir, Domain: domain}); err != nil {
				return "❌ <b>强制更换域名失败</b>\n" + html.EscapeString(Reason(err.Error(), 4)), false
			}
			return "⚠️ <b>DoT 域名已强制更换</b>\n当前域名：<code>" + html.EscapeString(domain) + "</code>\n本次没有签发新证书。请排查端口 80 / certbot 后，再点 <b>续期证书</b>。", true
		},

		SetDNS: func(ctx context.Context, kind, text string) string {
			parsed := DNSArg(text)
			if parsed == "" {
				return "DNS 格式无效。支持 IP 或 IP:53；多个地址用空格或逗号分隔。"
			}
			remote, local := readRemoteDNS(), readLocalDNS()
			if kind == "remote" {
				remote = parsed
			} else if kind == "local" {
				local = parsed
			} else {
				return "DNS 类型无效。"
			}
			if remote == "" || remote == "?" || local == "" || local == "?" {
				return "当前 DNS 配置不完整，请先在服务器上执行一次 --set-dns。"
			}
			_, err := dns.SetCustomDNS(dns.CustomDNSOptions{ConfDir: confDir, MosdnsDir: mosdnsDir, ConfigPath: filepath.Join(confDir, "5gpn-go.json"), Remote: remote, Local: local})
			if err != nil {
				return "❌ <b>DNS 上游更新失败</b>\n" + html.EscapeString(Reason(err.Error(), 4))
			}
			label := "国际 DNS"
			if kind == "local" {
				label = "国内 DNS"
			}
			return "✅ <b>" + label + " 已更新</b>\n<code>" + html.EscapeString(parsed) + "</code>"
		},

		RenewCert: func(ctx context.Context) string {
			if err := cert.New(cert.Config{Email: opts.CertEmail}).ForceRenew(ctx); err != nil {
				return "❌ <b>证书续期失败</b>\n<pre>" + html.EscapeString(TailOutput(err.Error(), 20, 1800)) + "</pre>"
			}
			return "✅ <b>证书已续期</b>并重载网关"
		},

		RestartServices: func(ctx context.Context) string {
			var results []string
			failed := false
			// Restart list follows the new architecture (D26):
			// gateway + current exit's bridge + iOS socket.
			for _, svc := range RestartServiceUnits(currentExit()) {
				// A nil Restart error is not proof the unit
				// came up (systemctl only reports the request
				// was issued), and a non-nil error used to be
				// discarded entirely while the verdict came
				// from Status() alone. Both are checked now,
				// as reloadGateway does.
				restartErr := ctl.Restart(ctx, svc)
				state := ctl.Status(ctx, svc)
				ok := restartErr == nil && (state == "active" || state == "listening")
				if !ok {
					failed = true
				}
				label := strings.TrimSuffix(svc, ".socket")
				mark := "✅"
				if !ok {
					mark = "❌"
				}
				line := mark + " " + html.EscapeString(label) + "（" + html.EscapeString(state) + "）"
				if restartErr != nil {
					line += "：重启失败：" + html.EscapeString(Reason(restartErr.Error(), 4))
				}
				results = append(results, line)
			}
			head := "✅ <b>服务已重启</b>"
			if failed {
				head = "❌ <b>部分服务重启异常</b>"
			}
			return head + "\n" + strings.Join(results, "\n")
		},

		UpdateRules: func(ctx context.Context) string {
			// P2: the builtin rule sets (Loyalsoldier cn-domain /
			// geoip:cn) are the lists now; the Bot reports the
			// cached counts and restarts the gateway so it reloads
			// them. Downloads are `5gpn-ctl --update-rules`' job
			// (this button never had a download step — it only
			// re-rendered from disk).
			loaded := ruleset.LoadBuiltinSetsCached(ruleset.NewFetcher(ruleset.CacheDir("")))
			if !loaded.Ready() {
				return "❌ <b>规则更新失败</b>\n规则集尚未下载（cn-domain / geoip:cn 无可用缓存），请先运行 5gpn-ctl --update-rules"
			}
			// The restart is the update here (the gateway
			// reloads the lists on start): a failed restart,
			// or a gateway that did not come back up, must
			// not be reported as success.
			if err := ctl.Restart(ctx, GatewayService); err != nil {
				return "❌ <b>规则更新失败</b>\n网关重启失败：" + html.EscapeString(Reason(err.Error(), 4))
			}
			if !service.IsActive(ctx, ctl, GatewayService) {
				return "❌ <b>规则更新失败</b>\n网关重启后未启动，规则尚未生效。"
			}
			return "✅ <b>规则已更新</b>\n" +
				fmt.Sprintf("• cn-domain：%d 域名", loaded.CNDomainCount()) + "\n" +
				fmt.Sprintf("• geoip:cn：%d 前缀", loaded.GeoIPCNCount())
		},

		// P8: probe diagnosis — the same layered trace as
		// 5gpn-ctl --probe (Manager.Probe), rendered into the
		// Bot message. In the Bot process the egress registry
		// is DIRECT-only (no dataplane wired), so a proxy
		// decision reports the exit missing explicitly at the
		// egress layer instead of silently falling back.
		Probe: func(ctx context.Context, target string) string {
			if errText := ValidateProbeTarget(target); errText != "" {
				return errText
			}
			if m == nil {
				return "❌ <b>诊断失败</b>\n诊断器未配置。"
			}
			tr := m.Probe(ctx, target)
			if tr == nil {
				return "❌ <b>诊断失败</b>\n未返回诊断结果。"
			}
			head := "✅ <b>诊断通过</b>"
			if !tr.OK() {
				head = "❌ <b>诊断未通过</b>"
			}
			return head + "\n<pre>" + html.EscapeString(strings.TrimRight(tr.String(), "\n")) + "</pre>"
		},

		IOSURL: func(ctx context.Context) (string, bool) {
			if domain := readDomain(); domain != "" {
				return IOSProfileURL(domain), true
			}
			if u := readFileTrimmed(filepath.Join(wwwDir, "ios-profile-url.txt")); u != "" {
				return u, true
			}
			return "", false
		},

		ExitNames:   func(ctx context.Context) []string { return exitNames() },
		Targets:     func(ctx context.Context) []string { return targets() },
		CurrentExit: func(ctx context.Context) string { return currentExit() },
		ExitType:    func(ctx context.Context, name string) string { return exitType(name) },
		ExitIP:      func(ctx context.Context) string { return exitIP(ctx) },
	}
}

// shortRulesetURL / rulesetTarget split a RULE-SET entry's Raw line
// for the show-rulesets display (tgbot.py op_show_rulesets shortens
// URLs over 50 chars).
func shortRulesetURL(e DelEntry) string {
	parts := strings.SplitN(e.Raw, ",", 3)
	if len(parts) < 2 {
		return e.Raw
	}
	u := strings.TrimSpace(parts[1])
	if len(u) > 50 {
		return u[:47] + "…"
	}
	return u
}

func rulesetTarget(e DelEntry) string {
	parts := strings.SplitN(e.Raw, ",", 3)
	if len(parts) < 3 {
		return ""
	}
	return strings.TrimSpace(parts[2])
}
