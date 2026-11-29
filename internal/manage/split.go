// The split/routing surface: app statuses, egress choices, rule
// diagnostics and the app check (5gpn-next internal/manage/apps.go).
package manage

import (
	"fmt"

	"github.com/Xiuyixx/5GPN-X/internal/apps"
	"github.com/Xiuyixx/5GPN-X/internal/policy"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
)

// AppStatus is one application's split state (5gpn-next AppStatus).
type AppStatus struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Emoji   string `json:"emoji"`
	EmojiID string `json:"emoji_id"`
	// Egress is empty when the app follows the default exit.
	Egress        string `json:"egress"`
	EgressDisplay string `json:"egress_display"`
	Core          int    `json:"core"`
	// ListDomains is the loaded community-list entry count; 0
	// while the lists have not downloaded yet, in which case
	// only the built-in Core domains apply.
	ListDomains int `json:"list_domains"`
}

// Apps returns every known application's split status, in catalog
// order (5gpn-next Apps).
func (m *Manager) Apps() []AppStatus {
	// Fix14: pick up rule-set cache changes before reporting the
	// list counts — a list the gateway's refresher (or a SetApp
	// pre-fetch) downloaded since this process started. The Bot
	// process has no other refresh path, so without this its app
	// screens would show the startup snapshot forever.
	m.refreshBuiltinSetsIfChanged()
	eng := m.Engine()
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AppStatus, 0, len(apps.All()))
	for _, a := range apps.All() {
		st := AppStatus{
			Key: a.Key, Name: a.Name, Emoji: a.Emoji, EmojiID: a.IconID,
			Egress: m.cfg.Apps[a.Key],
			Core:   len(a.Core),
		}
		st.EgressDisplay = m.egressDisplayLocked(st.Egress)
		if eng != nil {
			for _, l := range a.Lists {
				st.ListDomains += eng.DomainSetLen(apps.RuleSetName(l))
			}
		}
		out = append(out, st)
	}
	return out
}

// App returns one application's split status.
func (m *Manager) App(key string) (AppStatus, bool) {
	for _, st := range m.Apps() {
		if st.Key == key {
			return st, true
		}
	}
	return AppStatus{}, false
}

// AppEgressChoices returns the app-target choices as [name, display]
// pairs, DIRECT first, then the named exits (5gpn-next
// AppEgressChoices).
func (m *Manager) AppEgressChoices() [][2]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := [][2]string{{"DIRECT", "本机直出"}}
	for _, e := range m.cfg.Egress {
		if e.Name == "" || e.Name == "DIRECT" {
			continue
		}
		out = append(out, [2]string{e.Name, m.egressDisplayLocked(e.Name)})
	}
	return out
}

func (m *Manager) egressDisplayLocked(name string) string {
	switch name {
	case "":
		return "跟随默认"
	case "DIRECT":
		return "本机直出"
	}
	for _, e := range m.cfg.Egress {
		if e.Name == name {
			if e.DisplayName != "" {
				return e.DisplayName
			}
			return e.Name
		}
	}
	return name
}

// RuleProblems reports the rules-file lines that fail validation,
// keyed by 1-based line number (5gpn-next RuleProblems). With no
// rules store attached it reports on cfg.Rules instead.
func (m *Manager) RuleProblems() (map[int]string, error) {
	if s := m.rulesStore.Load(); s != nil {
		return s.RuleProblems()
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	opts := rules.NormalizeOptions{ExitCanonical: func(name string) (string, bool) {
		for _, e := range m.cfg.Egress {
			if e.Name == name {
				return e.Name, true
			}
		}
		return "", false
	}}
	out := map[int]string{}
	for i, line := range m.cfg.Rules {
		if _, err := rules.NormalizeLine(line, opts); err != nil {
			out[i+1] = err.Error()
		}
	}
	return out, nil
}

// ExplainRule matches a sample domain against the current engine
// and reports the rule that matched and what it means
// (5gpn-next ruleEffectLocked).
func (m *Manager) ExplainRule(sample string) (rule, effect string, err error) {
	if sample == "" {
		return "", "", fmt.Errorf("a sample domain is required")
	}
	d := m.Engine().Match("", sample)
	if d.Err != nil {
		return d.Rule, "", d.Err
	}
	return d.Rule, DescribeDecision(d), nil
}

// DescribeDecision renders a policy decision the way the Bot
// explains it (5gpn-next describeAction): what the phone does,
// and which IP the site sees.
func DescribeDecision(d policy.Decision) string {
	switch {
	case d.IsBlock():
		return "拦截（不连接）"
	case d.IsDirect():
		return "由手机直连（不经网关），网站看到手机 IP"
	case d.IsProxy():
		if d.Egress == "DIRECT" || d.Egress == "" {
			return "经网关、由网关本机直出，网站看到服务器 IP"
		}
		return fmt.Sprintf("经网关、经出口 %s，网站看到出口 IP", d.Egress)
	default:
		return "跟随默认出口"
	}
}

// AppDomainMismatch is one Core domain whose current decision does
// not match the app's target, with the rule that stole it.
type AppDomainMismatch struct {
	Domain   string
	Action   string
	Egress   string
	Rule     string
	Expected string
}

// AppCheck is the result of CheckApp: the app's target and the
// Core domains that do not currently route to it.
type AppCheck struct {
	Key           string
	Egress        string
	EgressDisplay string
	Mismatches    []AppDomainMismatch
}

// CheckApp re-evaluates an application's Core domains against the
// current engine and reports the ones that do not route to the
// app's target (5gpn-next CheckApp, "Current" half only). A
// mismatch names the rule that stole the domain -- usually a
// custom rule above the app rules, which is exactly the case the
// user must see before editing rules. An app with no egress set
// follows the default and cannot be checked.
//
// The "Domains" half of 5gpn-next's CheckApp (the egresses the
// trace log actually saw) is NOT portable: 5GPN-X keeps no
// persistent per-connection trace log (the monitor holds only
// counters), so there is nothing to re-read. This is stated
// here so nobody re-adds it as a silent no-op.
func (m *Manager) CheckApp(key string) (AppCheck, error) {
	a, ok := apps.Get(key)
	if !ok {
		return AppCheck{}, fmt.Errorf("unknown application %q", key)
	}
	m.mu.RLock()
	want := m.cfg.Apps[key]
	display := m.egressDisplayLocked(want)
	m.mu.RUnlock()
	res := AppCheck{Key: key, Egress: want, EgressDisplay: display}
	if want == "" {
		return res, fmt.Errorf("%s 当前跟随默认规则，选定出口后才能核对", a.Name)
	}
	eng := m.Engine()
	for _, domain := range a.Core {
		d := eng.Match("", domain)
		if d.Err != nil {
			res.Mismatches = append(res.Mismatches, AppDomainMismatch{
				Domain: domain, Rule: d.Rule, Expected: want,
			})
			continue
		}
		if !decisionMatchesTarget(d, want) {
			res.Mismatches = append(res.Mismatches, AppDomainMismatch{
				Domain: domain, Action: d.Action, Egress: d.Egress,
				Rule: d.Rule, Expected: want,
			})
		}
	}
	return res, nil
}

// decisionMatchesTarget reports whether a decision routes to the
// app's target: DIRECT means a proxy decision via the DIRECT
// egress (proxy:DIRECT), a named exit means a decision whose
// egress is that exit (a rule action or FINAL naming it).
func decisionMatchesTarget(d policy.Decision, want string) bool {
	if want == "DIRECT" {
		return d.IsProxy() && (d.Egress == "DIRECT" || d.Egress == "")
	}
	return d.Egress == want || d.Action == want
}
