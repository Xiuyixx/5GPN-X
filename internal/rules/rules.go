// Package rules parses and matches the ordered gateway rule language,
// and compiles rules + egress into the intermediate model the engine
// consumes. Rule lines are canonicalised at write time
// (NormalizeLine, 5gpn-next normalizeRuleLocked): KIND,VALUE,ACTION
// with the action one of direct / block / proxy / proxy:<Exit>.
// There is no policy map anymore: a rule's action names its target
// directly, and an unknown exit is rejected at write time instead
// of being resolved through a category file at load time.
package rules

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

type Kind string

const (
	Domain        Kind = "DOMAIN"
	DomainSuffix  Kind = "DOMAIN-SUFFIX"
	DomainKeyword Kind = "DOMAIN-KEYWORD"
	IPCIDR        Kind = "IP-CIDR"
	IPCIDR6       Kind = "IP-CIDR6"
	RuleSet       Kind = "RULE-SET"
	RuleSetAlt    Kind = "RULESET"
	GEOSITE       Kind = "GEOSITE"
	GEOIP         Kind = "GEOIP"
	Final         Kind = "FINAL"
)

// DefaultRulesText is the built-in default smart-routing rules
// (lib/rules-default.conf). These are ALWAYS merged ahead of (higher
// priority than) the imported rules.
const DefaultRulesText = `# Built-in default smart-routing rules.
#
# These are ALWAYS merged ahead of (higher priority than) your imported rules,
# and survive reinstalls / re-imports.
#
# Speedtest endpoints — kept separate so the speed test can be sent
# through a chosen exit (or direct) independently of everything
# else. The bare proxy action follows the default exit, exactly
# like any other unmatched foreign traffic.
RULE-SET,https://clashios.app/static/rules/speedtest-domain-set.yaml,proxy
`

// DefaultRules returns the built-in default rules as lines.
func DefaultRules() []string {
	var out []string
	for _, line := range strings.Split(DefaultRulesText, "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

// Rule is one parsed routing rule. Target is the canonical action
// as written (direct / block / proxy / proxy:<Exit>); Resolved is
// the same action after Compile validated the exit. Set is the
// loaded rule set for RULE-SET/GEOIP rules, attached by ParseTable.
type Rule struct {
	Kind     Kind
	Value    string
	Target   string
	Resolved string
	Raw      string
	Set      *ruleset.Set
	prefix   netip.Prefix
}

// Category returns the rule's action (its Target as written). Kept
// for the historical name; rules no longer have categories.
func (r Rule) Category() string { return r.Target }

// Matches reports whether the rule matches a domain and/or IP. A
// RULE-SET/GEOIP rule matches through its loaded Set; an
// unresolved set never matches.
func (r Rule) Matches(domain string, ip netip.Addr) bool {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	switch r.Kind {
	case Domain:
		return domain != "" && domain == r.Value
	case DomainSuffix:
		return domain != "" && (domain == r.Value || strings.HasSuffix(domain, "."+r.Value))
	case DomainKeyword:
		return domain != "" && strings.Contains(domain, r.Value)
	case IPCIDR:
		return ip.IsValid() && r.prefix.Contains(ip)
	case RuleSet, RuleSetAlt, GEOSITE, GEOIP:
		if r.Set == nil {
			return false
		}
		if domain != "" && r.Set.MatchDomain(domain) {
			return true
		}
		return ip.IsValid() && r.Set.MatchIP(ip)
	}
	return false
}

// Parse parses custom rules (the historical contract): each line is
// <type>,<value>,<target>, canonicalised by NormalizeLine
// (5gpn-next normalizeRuleLocked). FINAL/MATCH is rejected here —
// it belongs to the default egress, not custom rules. IP-CIDR6 is
// normalised to IP-CIDR, GEOSITE to RULE-SET. The whole parse
// fails on the first bad line, naming it: a write is either fully
// valid or rejected, so a bad edit can never half-land.
func Parse(lines []string, validTarget func(string) bool) ([]Rule, error) {
	out := make([]Rule, 0, len(lines))
	for lineNo, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		r, err := parseLine(lineNo+1, line, validTarget, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// parseLine normalises one rule line (value + action) and builds
// the Rule. validTarget, when non-nil, must accept the action's
// exit name (a bare name or the name after "proxy:"); knownSet,
// when non-nil, must accept a RULE-SET/GEOIP value.
func parseLine(lineNo int, line string, validTarget func(string) bool, knownSet func(kind Kind, value string) bool) (Rule, error) {
	opts := NormalizeOptions{KnownSet: knownSet}
	if validTarget != nil {
		opts.ExitCanonical = func(name string) (string, bool) {
			if validTarget(name) {
				return name, true
			}
			return "", false
		}
	}
	canonical, err := NormalizeLine(line, opts)
	if err != nil {
		return Rule{}, fmt.Errorf("line %d: %w", lineNo, err)
	}
	kind, value, action, err := SplitCanonical(canonical)
	if err != nil {
		return Rule{}, fmt.Errorf("line %d: %w", lineNo, err)
	}
	r := Rule{Kind: kind, Value: value, Target: action, Raw: canonical}
	if kind == IPCIDR {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return Rule{}, fmt.Errorf("line %d: invalid CIDR %q", lineNo, value)
		}
		r.prefix = prefix.Masked()
	}
	return r, nil
}

// Table is a fully parsed rule file: the ordered rules and the FINAL
// policy ("" when no FINAL line is present).
type Table struct {
	Rules []Rule
	Final string
}

// ParseTable parses a complete rule file (defaults + imported rules).
// FINAL must be the last line and needs exactly one action; rules
// after FINAL are an error. RULE-SET/GEOIP rules are resolved
// through resolve (nil leaves Set unset). Every rule line is
// canonicalised by NormalizeLine; the whole parse fails on the
// first bad line, naming it.
func ParseTable(lines []string, validTarget func(string) bool, resolve func(kind Kind, value string) (*ruleset.Set, error)) (*Table, error) {
	t := &Table{}
	finalSeen := false
	for lineNo, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if finalSeen {
			return nil, fmt.Errorf("line %d: rules after FINAL are not allowed; FINAL must be last", lineNo+1)
		}
		parts := strings.Split(line, ",")
		kind := Kind(strings.ToUpper(strings.TrimSpace(parts[0])))
		if kind == Final || kind == "MATCH" {
			if len(parts) != 2 || strings.TrimSpace(parts[1]) == "" {
				return nil, fmt.Errorf("line %d: FINAL needs exactly one action", lineNo+1)
			}
			// Canonicalise the FINAL action (a bare exit name
			// becomes proxy:<Exit>); an unknown exit is
			// rejected with the line number.
			finalAction, err := CanonicalAction(strings.TrimSpace(parts[1]), NormalizeOptions{ExitCanonical: exitCanonicalFromValidTarget(validTarget)})
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNo+1, err)
			}
			t.Final = finalAction
			finalSeen = true
			continue
		}
		r, err := parseLine(lineNo+1, line, validTarget, nil)
		if err != nil {
			return nil, err
		}
		if resolve != nil {
			switch r.Kind {
			case RuleSet, GEOIP:
				set, err := resolve(r.Kind, r.Value)
				if err != nil {
					return nil, fmt.Errorf("line %d: %w", lineNo+1, err)
				}
				r.Set = set
			}
		}
		t.Rules = append(t.Rules, r)
	}
	return t, nil
}

// exitCanonicalFromValidTarget adapts a validTarget predicate to the
// ExitCanonical form NormalizeLine wants (nil stays nil).
func exitCanonicalFromValidTarget(validTarget func(string) bool) func(string) (string, bool) {
	if validTarget == nil {
		return nil
	}
	return func(name string) (string, bool) {
		if validTarget(name) {
			return name, true
		}
		return "", false
	}
}

// Provider is a rule-provider entry for the intermediate model: one
// RULE-SET/GEOIP source, identified by its tag.
type Provider struct {
	Tag      string `json:"tag"`
	Source   string `json:"source"`
	Behavior string `json:"behavior"`
	Format   string `json:"format"`
	URL      string `json:"url,omitempty"`
	Path     string `json:"path,omitempty"`
}

// Model is the data-plane-independent intermediate model: the parsed
// rule table with resolved targets, the FINAL target, the rule
// providers, and the referenced exit names. M13 renders this as
// sing-box JSON.
type Model struct {
	Rules     []Rule     `json:"rules"`
	Final     string     `json:"final"`
	Providers []Provider `json:"providers,omitempty"`
	Exits     []string   `json:"exits,omitempty"`
}

// Compile resolves a parsed table into a Model: every rule action
// and the FINAL action are validated through resolveTarget, which
// receives a canonical action (direct / block / proxy /
// proxy:<Exit>) and returns it unchanged or an error for an
// unknown exit. The providers and referenced exits are collected.
// Rules whose kind is RULE-SET/GEOIP contribute a Provider entry.
func Compile(t *Table, resolveTarget func(action string) (string, error)) (*Model, error) {
	m := &Model{}
	providers := map[string]Provider{}
	var exits []string
	noteExit := func(action string) {
		name := strings.TrimPrefix(action, "proxy:")
		if name == "DIRECT" || name == "REJECT" || name == "" || action == "direct" || action == "block" || action == "proxy" {
			return
		}
		for _, e := range exits {
			if e == name {
				return
			}
		}
		exits = append(exits, name)
	}
	for _, r := range t.Rules {
		resolved, err := resolveTarget(r.Target)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.Raw, err)
		}
		r.Resolved = resolved
		noteExit(resolved)
		switch r.Kind {
		case RuleSet, GEOIP:
			p := providerFor(r)
			if _, ok := providers[p.Tag]; !ok {
				providers[p.Tag] = p
			}
		}
		m.Rules = append(m.Rules, r)
	}
	if t.Final != "" {
		resolved, err := resolveTarget(t.Final)
		if err != nil {
			return nil, fmt.Errorf("FINAL %s: %w", t.Final, err)
		}
		m.Final = resolved
		noteExit(resolved)
	}
	for _, p := range providers {
		m.Providers = append(m.Providers, p)
	}
	sort.Slice(m.Providers, func(i, j int) bool { return m.Providers[i].Tag < m.Providers[j].Tag })
	sort.Strings(exits)
	m.Exits = exits
	return m, nil
}

// providerFor builds the Provider entry for a set-backed rule.
func providerFor(r Rule) Provider {
	switch r.Kind {
	case GEOIP:
		return Provider{Tag: ruleset.GeoipTag(r.Value), Source: ruleset.GeoipURL(r.Value),
			Behavior: "ipcidr", Format: "text", URL: ruleset.GeoipURL(r.Value)}
	default:
		p := Provider{Tag: ruleset.ProviderTag(r.Value), Source: r.Value}
		if r.Set != nil {
			p.Behavior = r.Set.Behavior.String()
			p.Path = r.Set.CachedPath
			if r.Set.Source != "" {
				p.Source = r.Set.Source
			}
		}
		if strings.HasPrefix(strings.ToLower(r.Value), "http://") || strings.HasPrefix(strings.ToLower(r.Value), "https://") {
			p.URL = r.Value
			if strings.HasSuffix(strings.ToLower(strings.SplitN(r.Value, "?", 2)[0]), ".mrs") {
				p.Format = "mrs"
			} else if strings.HasSuffix(strings.ToLower(r.Value), ".txt") || strings.HasSuffix(strings.ToLower(r.Value), ".list") {
				p.Format = "text"
			} else {
				p.Format = "yaml"
			}
		} else if strings.HasSuffix(strings.ToLower(r.Value), ".mrs") {
			p.Format = "mrs"
		} else if !ruleset.IsManagerSetName(r.Value) {
			// A bare geosite name (GEOSITE folded to RULE-SET):
			// the MetaCubeX text list, the same source the app
			// lists use (5gpn-next form).
			p.Source = ruleset.GeositeURL(r.Value)
			p.URL = p.Source
			p.Format = "text"
		} else {
			p.Format = "text"
		}
		return p
	}
}
