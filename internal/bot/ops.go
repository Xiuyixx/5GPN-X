package bot

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/manage"
)

// Pure helpers ported from tgbot.py (no I/O, fully unit-tested).

var (
	// EXIT_NAME_RE: ^(local|[\w\-\u4e00-\u9fff]{1,16})$
	exitNameRe    = regexp.MustCompile(`^(local|[\w\-` + "\u4e00-\u9fff" + `]{1,16})$`)
	exitAddNameRe = regexp.MustCompile(`^[\w\-` + "\u4e00-\u9fff" + `]{1,16}$`)
	// DOMAIN_RE from tgbot.py, minus the (?=.{1,253}$) lookahead Go's
	// RE2 cannot express; the length cap is enforced in ValidDomain.
	domainRe           = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}$`)
	dnsListRe          = regexp.MustCompile(`^[0-9A-Fa-f:.\[\],\s]+$`)
	proxyURIRe         = regexp.MustCompile(`^(ss|vmess|trojan|vless|hysteria2|hy2|tuic|anytls|socks5h|socks5|socks|http|https)://`)
	ansiRe             = regexp.MustCompile("\x1b\\[[0-9;]*m")
	supportedExitLinks = "ss:// vmess:// trojan:// vless:// hysteria2:// tuic:// anytls:// socks5:// http://"
)

// SupportedExitLinks is tgbot.py SUPPORTED_EXIT_LINKS.
const SupportedExitLinks = "ss:// vmess:// trojan:// vless:// hysteria2:// tuic:// anytls:// socks5:// http://"

func ValidExitName(name string) bool    { return exitNameRe.MatchString(name) }
func ValidExitAddName(name string) bool { return exitAddNameRe.MatchString(name) }
func ValidDomain(domain string) bool {
	return len(domain) >= 1 && len(domain) <= 253 && domainRe.MatchString(domain)
}

// StripANSI removes ANSI colour escapes (tgbot.py _strip_ansi).
func StripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

// Reason extracts a short human-readable reason from command output
// (tgbot.py _reason): error-looking lines, last 4, max 600 chars.
func Reason(out string, n int) string {
	var lines []string
	for _, line := range strings.Split(StripANSI(out), "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, strings.TrimSpace(line))
		}
	}
	errRe := regexp.MustCompile(`(?i)\[!]|\[ERR]|error|fail|invalid|拒绝|失败`)
	var errs []string
	for _, line := range lines {
		if errRe.MatchString(line) {
			errs = append(errs, line)
		}
	}
	picked := errs
	if len(picked) == 0 {
		picked = lines
	}
	if len(picked) > n {
		picked = picked[len(picked)-n:]
	}
	text := strings.Join(picked, "\n")
	if len(text) > 600 {
		return text[:600] + "…"
	}
	return text
}

// TailOutput keeps the last n non-empty lines, max limit chars
// (tgbot.py _tail_output).
func TailOutput(out string, n, limit int) string {
	var lines []string
	for _, line := range strings.Split(StripANSI(out), "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, strings.TrimRight(line, " \t"))
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	text := strings.Join(lines, "\n")
	if text == "" {
		text = "(no output)"
	}
	if len(text) > limit {
		return text[len(text)-limit:] + "…"
	}
	return text
}

// MaskURISecret hides credentials in a proxy URI (tgbot.py
// mask_uri_secret): vmess:// becomes "vmess://***", others become
// scheme://host[:port][#fragment[:12]].
func MaskURISecret(uri string) string {
	text := strings.TrimSpace(uri)
	if text == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(text), "vmess://") {
		return "vmess://***"
	}
	parsed, err := url.Parse(text)
	if err != nil || parsed.Scheme == "" {
		if len(text) > 24 {
			return text[:24] + "…"
		}
		return text
	}
	host := parsed.Hostname()
	if host == "" {
		host = "?"
	}
	label := parsed.Scheme + "://" + host
	if parsed.Port() != "" {
		label += ":" + parsed.Port()
	}
	if parsed.Fragment != "" {
		frag := parsed.Fragment
		if len(frag) > 12 {
			frag = frag[:12]
		}
		label += "#" + frag
	}
	return label
}

// CleanExitName derives a valid exit name from free text
// (tgbot.py clean_exit_name).
func CleanExitName(name string) string {
	name, _ = url.PathUnescape(strings.TrimSpace(name))
	name = regexp.MustCompile(`[^\w\-`+"\u4e00-\u9fff"+`]+`).ReplaceAllString(name, "-")
	name = strings.Trim(name, "-_")
	if len([]rune(name)) > 16 {
		name = string([]rune(name)[:16])
	}
	name = strings.Trim(name, "-_")
	if name == "" || name == "local" || !exitAddNameRe.MatchString(name) {
		return ""
	}
	return name
}

// UniqueExitName returns a non-conflicting name derived from name
// (tgbot.py unique_exit_name); "" when impossible.
func UniqueExitName(name string, existing map[string]bool) string {
	base := CleanExitName(name)
	if base == "" {
		return ""
	}
	if !existing[base] {
		return base
	}
	for i := 2; i < 100; i++ {
		suffix := "-" + strconv.Itoa(i)
		// Python: (base[:16-len(suffix)] + suffix).strip("-_")
		cand := strings.Trim(truncateRunes(base, 16-len(suffix))+suffix, "-_")
		if cand != "" && !existing[cand] && exitAddNameRe.MatchString(cand) {
			return cand
		}
	}
	return ""
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// truncateRunes is Python-style safe slicing: first n runes, or the
// whole string when it is shorter (Go slicing would panic).
func truncateRunes(s string, n int) string {
	if n < 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

func b64decodeText(s string) string {
	pad := strings.Repeat("=", (-len(s))%4)
	for _, dec := range []func(string) ([]byte, error){base64.URLEncoding.DecodeString, base64.StdEncoding.DecodeString} {
		if data, err := dec(s + pad); err == nil {
			return string(data)
		}
	}
	return ""
}

// ExitNameFromURI derives an exit name from a URI fragment (or the
// vmess "ps" field), de-conflicted against existing names.
func ExitNameFromURI(uri string, existing map[string]bool) string {
	if strings.HasPrefix(strings.ToLower(uri), "vmess://") {
		var data struct {
			PS string `json:"ps"`
		}
		_ = json.Unmarshal([]byte(b64decodeText(strings.TrimSpace(uri[len("vmess://"):]))), &data)
		return UniqueExitName(data.PS, existing)
	}
	parsed, err := url.Parse(uri)
	if err != nil {
		return ""
	}
	return UniqueExitName(parsed.Fragment, existing)
}

// AddExitItem is one parsed node link for batch adding.
type AddExitItem struct {
	Index       int
	Name        string
	Payload     string
	Masked      string
	FinalName   string
	IsWireGuard bool
}

// ParseAddExitInput parses one add-exit payload (tgbot.py
// parse_add_exit_input): returns (name, config, errText).
func ParseAddExitInput(payload string, existing map[string]bool) (string, string, string) {
	config := strings.TrimSpace(payload)
	if config == "" {
		return "", "", "请直接粘贴一条节点链接，或发送 <code>出口名 链接</code>。"
	}
	first := strings.TrimSpace(strings.Split(config, "\n")[0])
	parts := strings.Fields(first)
	if len(parts) == 2 && exitAddNameRe.MatchString(parts[0]) && parts[0] != "local" && proxyURIRe.MatchString(strings.TrimSpace(parts[1])) {
		return parts[0], strings.Replace(config, first, strings.TrimSpace(parts[1]), 1), ""
	}
	if strings.Contains(config, "[Interface]") && strings.Contains(config, "[Peer]") {
		return "", "", "WireGuard 配置本身没有节点名称。请改用命令行指定出口名添加。"
	}
	if !proxyURIRe.MatchString(first) {
		return "", "", "无法识别。请直接粘贴支持的节点链接：<code>" + SupportedExitLinks + "</code>，或整段 WireGuard 配置。"
	}
	// A remark that sanitizes to nothing is not an error anymore
	// (fix10, 5gpn-next): the batch namer auto-generates a
	// node<N> name for it, so a pasted node with a free-form
	// remark never fails on the name.
	name := ExitNameFromURI(first, existing)
	return name, config, ""
}

func normalizeBatchAddLine(line string) (explicitName, configText, raw string) {
	raw = strings.TrimSpace(line)
	if raw == "" {
		return "", "", ""
	}
	parts := strings.Fields(raw)
	if len(parts) == 2 && exitAddNameRe.MatchString(parts[0]) && parts[0] != "local" && proxyURIRe.MatchString(strings.TrimSpace(parts[1])) {
		return parts[0], strings.TrimSpace(parts[1]), raw
	}
	return "", raw, raw
}

// ParseAddExitInputs parses a multi-line add-exit payload (tgbot.py
// parse_add_exit_inputs).
func ParseAddExitInputs(payload string, existing map[string]bool) ([]AddExitItem, string) {
	var lines []string
	for _, line := range strings.Split(payload, "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, strings.TrimSpace(line))
		}
	}
	if len(lines) == 0 {
		return nil, "请直接粘贴一条或多条节点链接，每行一条。"
	}
	var items []AddExitItem
	for i, line := range lines {
		index := i + 1
		explicitName, configText, raw := normalizeBatchAddLine(line)
		if strings.Contains(configText, "[Interface]") && strings.Contains(configText, "[Peer]") {
			return nil, fmt.Sprintf("第 %d 行是 WireGuard 配置。Bot 批量添加仅支持 URI；WireGuard 请改用命令行指定名称添加。", index)
		}
		name, cfg, errText := ParseAddExitInput(raw, existing)
		if explicitName != "" {
			name, cfg, errText = explicitName, configText, ""
		}
		if errText != "" {
			return nil, fmt.Sprintf("第 %d 行：%s", index, errText)
		}
		items = append(items, AddExitItem{Index: index, Name: name, Payload: strings.TrimSpace(cfg), Masked: MaskURISecret(cfg)})
	}
	return items, ""
}

// AssignBatchNames de-conflicts batch item names against the reserved
// set (tgbot.py op_add_exit_batch, first pass). Names are sanitized
// first (CleanExitName), so a pasted remark with spaces becomes
// "a-b" here — the same name the Manager will store — instead of
// reaching the store with a space in it. A name that sanitizes to
// nothing auto-generates a unique node<N> name (5gpn-next
// fallback) instead of failing the add.
func AssignBatchNames(items []AddExitItem, reserved map[string]bool) []AddExitItem {
	assigned := map[string]bool{}
	out := make([]AddExitItem, len(items))
	copy(out, items)
	for i, item := range out {
		final := CleanExitName(item.Name)
		if final == "" {
			final = generateBatchNodeName(reserved, assigned)
		} else if reserved[final] || assigned[final] {
			base := final
			final = ""
			for n := 2; n < 100; n++ {
				suffix := "-" + strconv.Itoa(n)
				cand := strings.Trim(truncateRunes(base, 16-len(suffix))+suffix, "-_")
				if cand != "" && !reserved[cand] && !assigned[cand] && exitAddNameRe.MatchString(cand) {
					final = cand
					break
				}
			}
			if final == "" {
				// De-conflict exhausted: fall back to a
				// generated name rather than failing the add.
				final = generateBatchNodeName(reserved, assigned)
			}
		}
		if final != "" {
			assigned[final] = true
		}
		out[i].FinalName = final
	}
	return out
}

// generateBatchNodeName picks a free "node<N>" name (5gpn-next's
// node<timestamp%10000> fallback) that neither the reserved set
// nor the already-assigned batch names use. "" when exhausted.
func generateBatchNodeName(reserved, assigned map[string]bool) string {
	base := int(time.Now().Unix() % 10000)
	for i := 0; i < 10000; i++ {
		cand := fmt.Sprintf("node%d", (base+i)%10000)
		if !reserved[cand] && !assigned[cand] {
			return cand
		}
	}
	return ""
}

// ValidateRuleValue mirrors tgbot.py validate_rule_value.
func ValidateRuleValue(ruleType, value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "匹配值不能为空。"
	}
	switch ruleType {
	case "DOMAIN", "DOMAIN-SUFFIX":
		if !domainRe.MatchString(value) {
			return "域名格式无效。"
		}
	case "DOMAIN-KEYWORD":
		if strings.ContainsAny(value, "\r\n,") {
			return "DOMAIN-KEYWORD 不能包含逗号或换行。"
		}
	case "GEOSITE", "GEOIP":
		if !regexp.MustCompile(`^[A-Za-z0-9._:-]+$`).MatchString(value) {
			return ruleType + " 名称无效。"
		}
	case "IP-CIDR":
		if _, _, err := net.ParseCIDR(value); err != nil {
			// ipaddress.ip_network(strict=False) also accepts a bare IP.
			if ip := net.ParseIP(value); ip == nil {
				return "IP-CIDR 格式无效。"
			}
		}
	}
	return ""
}

// RuleValuePrompt is tgbot.py rule_value_prompt.
func RuleValuePrompt(ruleType string) string {
	hints := map[string]string{
		"DOMAIN":         "精确匹配一个域名（不含子域名）。\n示例：<code>openai.com</code>",
		"DOMAIN-SUFFIX":  "匹配该域名及其所有子域名。\n示例：<code>google.com</code>",
		"DOMAIN-KEYWORD": "域名中包含该关键词即匹配。\n示例：<code>netflix</code>",
		"GEOSITE":        "按 GeoSite 网站分类匹配（如 telegram、netflix）。\n示例：<code>telegram</code>",
		"GEOIP":          "按目标 IP 的归属地区匹配（国家/地区代码）。\n示例：<code>cn</code>",
		"IP-CIDR":        "匹配目标 IP 网段（CIDR 格式）。\n示例：<code>1.2.3.0/24</code>",
	}
	return "➕ <b>添加规则</b>\n\n已选择类型：<code>" + html.EscapeString(ruleType) + "</code>\n请发送匹配值。\n\n" + hints[ruleType]
}

// ValidateRuleSetURL is tgbot.py validate_ruleset_url.
func ValidateRuleSetURL(raw string) string {
	u := strings.TrimSpace(raw)
	if u == "" {
		return "URL 不能为空。"
	}
	if !regexp.MustCompile(`^https?://\S+$`).MatchString(u) {
		return "规则集必须是 http(s) URL。"
	}
	return ""
}

// DNSArg parses a DNS upstream list (tgbot.py _dns_arg): IPs or
// IP:53, space/comma separated. Returns "" when invalid.
func DNSArg(text string) string {
	value := strings.TrimSpace(text)
	if value == "" {
		return ""
	}
	if !dnsListRe.MatchString(value) {
		return ""
	}
	items := strings.Fields(strings.ReplaceAll(value, ",", " "))
	var normalized []string
	for _, item := range items {
		var host, portText string
		candidate := item
		if strings.HasPrefix(candidate, "[") {
			if !strings.HasSuffix(candidate, "]") && !strings.Contains(candidate, "]:") {
				return ""
			}
			end := strings.Index(candidate, "]")
			host = candidate[1:end]
			if candidate[end:end+2] == "]:" {
				portText = candidate[end+2:]
			} else {
				portText = "53"
			}
		} else {
			// rpartition(":") equivalent.
			if idx := strings.LastIndex(candidate, ":"); idx >= 0 {
				host, portText = candidate[:idx], candidate[idx+1:]
				if strings.Contains(host, ":") {
					host, portText = candidate, "53"
				}
			} else {
				host, portText = candidate, "53"
			}
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return ""
		}
		port, err := strconv.Atoi(portText)
		if err != nil || port != 53 {
			return ""
		}
		if strings.Contains(candidate, ":") && !strings.HasPrefix(candidate, "[") {
			normalized = append(normalized, candidate)
		} else {
			normalized = append(normalized, ip.String())
		}
	}
	return strings.Join(normalized, " ")
}

// FormatCheckExitRow is tgbot.py _format_check_exit_row.
func FormatCheckExitRow(name, endpoint, state string) string {
	marks := map[string]string{"UP": "✅", "DOWN": "❌", "N/A": "➖", "N/A?": "➖", "n/a": "➖"}
	upper := strings.ToUpper(state)
	mark := marks[upper]
	if mark == "" {
		// "UP 12ms": the end-to-end check's latency suffix
		// (fix11); the mark is still ✅.
		if strings.HasPrefix(upper, "UP ") {
			mark = "✅"
		} else {
			mark = "➖"
		}
	}
	detail := "<i>n/a</i>"
	if endpoint != "" && endpoint != "-" {
		detail = "<code>" + html.EscapeString(endpoint) + "</code>"
	}
	// fix11: the check is end to end now (a real GET through
	// the exit's bridge), so UP means the proxy carries
	// traffic -- the old "未验证代理" label no longer applies.
	labels := map[string]string{
		"UP": "端到端连通（已验证代理）", "DOWN": "端到端不通",
		"DNS_ERROR":    "服务器 DNS 解析失败，节点状态未知",
		"UDP_UNTESTED": "UDP 节点：不适用 TCP 探测",
		"TIMEOUT":      "探测超时，节点状态未知", "UNKNOWN": "缺少探测信息",
	}
	label := labels[upper]
	if label == "" {
		if strings.HasPrefix(upper, "UP ") {
			label = "端到端连通（" + strings.TrimSpace(state[3:]) + "）"
		} else {
			label = state
		}
	}
	return fmt.Sprintf("%s <b>%s</b>  %s — %s", mark, html.EscapeString(name), detail, html.EscapeString(label))
}

// ParseCheckExitsOutput parses --check-exits style output
// (tgbot.py parse_check_exits_output).
func ParseCheckExitsOutput(out string) [][3]string {
	var rows [][3]string
	splitRe := regexp.MustCompile(`\s{2,}`)
	for _, raw := range strings.Split(StripANSI(out), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		parts := splitRe.Split(line, -1)
		var name, endpoint, state string
		if len(parts) >= 3 {
			name = strings.TrimSpace(parts[0])
			endpoint = strings.TrimSpace(parts[1])
			if endpoint == "" {
				endpoint = "-"
			}
			state = strings.TrimSpace(parts[2])
		} else {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			name = fields[0]
			state = fields[len(fields)-1]
			endpoint = strings.TrimSpace(strings.Join(fields[1:len(fields)-1], " "))
			if endpoint == "" {
				endpoint = "-"
			}
		}
		if endpoint == "?" {
			endpoint = "-"
		}
		rows = append(rows, [3]string{name, endpoint, state})
	}
	return rows
}

// FormatCheckResults renders check results like tgbot.py op_check_exits.
func FormatCheckResults(rows [][3]string) string {
	if len(rows) == 0 {
		return "（没有可检查的出口）"
	}
	bad := false
	for _, r := range rows {
		if strings.ToUpper(r[2]) == "DOWN" {
			bad = true
		}
	}
	lines := []string{"🩺 <b>出口节点连通性</b>（端到端：经出口实测数据流）"}
	if bad {
		lines[0] += "　⚠️ 有出口未通过端到端探测"
	}
	for _, r := range rows {
		lines = append(lines, FormatCheckExitRow(r[0], r[1], r[2]))
	}
	return strings.Join(lines, "\n")
}

// ValidateProbeTarget checks a probe target ("example.com",
// "example.com:443", "1.2.3.4:8443"): a domain or IP, with an
// optional numeric port. "" means valid.
func ValidateProbeTarget(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "诊断目标不能为空。"
	}
	host, portText, err := net.SplitHostPort(s)
	if err != nil {
		// No port: the whole string is the host (a bare IPv6
		// without brackets also lands here and is rejected
		// below unless it parses as an IP).
		host, portText = s, ""
	}
	if portText != "" {
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return "端口无效（1-65535）。"
		}
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "诊断目标不能为空。"
	}
	if net.ParseIP(host) != nil || ValidDomain(host) {
		return ""
	}
	return "目标格式无效：域名或 IP，可带 :端口（默认 443）。"
}

// Ops is the set of management operations the Handler drives. Every
// field is a function so tests can stub exactly the operations a case
// needs; a nil field means "not wired" and the handler answers with
// the generic failure text instead of crashing.
type Ops struct {
	Status        func(ctx context.Context) string
	ExitsOverview func(ctx context.Context) string
	ExitDetail    func(ctx context.Context, name string) string
	SetExit       func(ctx context.Context, name string) string
	AddExits      func(ctx context.Context, items []AddExitItem) string
	DeleteExit    func(ctx context.Context, name string) string
	RenameExit    func(ctx context.Context, oldName, newName string) string
	CheckExits    func(ctx context.Context) string
	// TestExit probes ONE exit end to end (the detail page's
	// "测试" button): latency or the real failure reason
	// (fix11). CheckExits is the whole-list version.
	TestExit func(ctx context.Context, name string) string
	// ReloadGateway signals the gateway process to pick up a
	// changed default exit (SIGHUP hot reload, fix11); the
	// switch/delete/rename ops call it after a change that
	// moves the default.
	ReloadGateway  func(ctx context.Context) error
	ShowRules      func(ctx context.Context) string
	ShowRuleSets   func(ctx context.Context) string
	RuleEntries    func(ctx context.Context) []DelEntry
	RuleSetEntries func(ctx context.Context) []DelEntry
	SetRules       func(ctx context.Context, text string) string
	AddRule        func(ctx context.Context, line string) string
	AddRuleSet     func(ctx context.Context, source, target string) string
	DeleteRule     func(ctx context.Context, index int, token string) string
	DeleteRuleSet  func(ctx context.Context, index int, token string) string
	// Split/routing (fix13, 5gpn-next): the policy map is gone, so
	// the Bot reads the split state straight from the Manager.
	// Apps/App report the per-app split state (list-domain counts
	// included); AppEgressChoices is DIRECT first, then the named
	// exits; CheckApp re-evaluates an app's Core domains against
	// its target and names the rule that stole any mismatch;
	// RuleProblems flags the rules-file lines that fail validation
	// (1-based file line numbers, from Manager.RuleProblems);
	// LegacyRuleLines is the raw lines still written with a legacy
	// category action; ExplainRule matches a sample domain and
	// reports the rule that matched and what it means.
	Apps              func(ctx context.Context) []manage.AppStatus
	App               func(ctx context.Context, key string) (manage.AppStatus, bool)
	AppEgressChoices  func(ctx context.Context) [][2]string
	CheckApp          func(ctx context.Context, key string) (manage.AppCheck, error)
	RuleProblems      func(ctx context.Context) (map[int]string, error)
	LegacyRuleLines   func(ctx context.Context) []string
	ExplainRule       func(ctx context.Context, sample string) (rule, effect string, err error)
	DotStatus         func(ctx context.Context) string
	SetDotDomain      func(ctx context.Context, domain string) (string, string)
	ForceSetDotDomain func(ctx context.Context, domain string) string
	SetDNS            func(ctx context.Context, kind, text string) string
	RenewCert         func(ctx context.Context) string
	RestartServices   func(ctx context.Context) string
	Logs              func(ctx context.Context, service string) string
	UpdateRules       func(ctx context.Context) string
	IOSURL            func(ctx context.Context) (string, bool)
	// P8: probe diagnosis (same layered trace as 5gpn-ctl
	// --probe) and health-monitor alert settings. Probe runs
	// the trace and renders it as a Bot message. MonitorState
	// reports the live threshold / cooldown / switch; a zero
	// after or cooldownMin in SetMonitorAlerts leaves that
	// item unchanged, a nil disabled leaves the switch
	// unchanged. SetMonitorAlerts persists into the shared
	// config even when no monitor is wired in this process
	// (P7); the gateway applies it on its next reload.
	Probe            func(ctx context.Context, target string) string
	MonitorSettings  func(ctx context.Context) string
	MonitorState     func(ctx context.Context) (after, cooldownMin int, disabled, wired bool)
	SetMonitorAlerts func(ctx context.Context, after, cooldownMin int, disabled *bool) string
	ExitNames        func(ctx context.Context) []string
	Targets          func(ctx context.Context) []string
	CurrentExit      func(ctx context.Context) string
	ExitType         func(ctx context.Context, name string) string
	ExitIP           func(ctx context.Context) string
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ruleSampleDomain extracts a matchable sample domain from a rule
// line, for ExplainRule: only DOMAIN / DOMAIN-SUFFIX lines name a
// domain to probe (a keyword, GEOIP or rule-set value has no single
// sample domain). "" means the rule has no explainable sample.
func ruleSampleDomain(line string) string {
	parts := strings.Split(strings.TrimSpace(line), ",")
	if len(parts) != 3 {
		return ""
	}
	kind := strings.ToUpper(strings.TrimSpace(parts[0]))
	if kind != "DOMAIN" && kind != "DOMAIN-SUFFIX" {
		return ""
	}
	val := strings.ToLower(strings.TrimSpace(parts[1]))
	val = strings.TrimPrefix(strings.TrimPrefix(val, "*"), ".")
	val = strings.TrimSuffix(val, ".")
	if !ValidDomain(val) {
		return ""
	}
	return val
}
