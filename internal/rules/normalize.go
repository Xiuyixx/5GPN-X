// Rule normalisation (5gpn-next internal/manage normalizeRuleLocked).
//
// One rule line is "TYPE,VALUE,ACTION". NormalizeLine validates it
// and returns its canonical form, so a rule is either stored
// canonical or rejected with a clear reason at write time — never
// silently stored in a form the engine reads differently, and never
// stored with an exit that does not exist.
//
// Canonical form (5gpn-next):
//   - kind upper-cased; IP-CIDR6 folds to IP-CIDR; a trailing
//     "no-resolve" field is stripped; FINAL/MATCH are rejected
//     (the default exit lives in the exit switch, not in a rule).
//   - DOMAIN / DOMAIN-SUFFIX values are lower-cased, a trailing dot
//     is stripped, and a leading "*." is stripped for suffixes;
//     they must be valid domains (validDomain).
//   - DOMAIN-KEYWORD values are lower-cased.
//   - IP-CIDR values are masked to canonical form; a bare IP becomes
//     a /32 (or /128) prefix.
//   - GEOIP values are upper-cased; only CN has data (5gpn-next).
//   - GEOSITE folds to RULE-SET: 5gpn-next has no GEOSITE kind, the
//     community lists are RULE-SETs by name.
//   - the action canonicalises to direct / block / proxy /
//     proxy:<Exit>. A bare exit name means proxy to that exit (case
//     insensitive, display names allowed when the resolver knows
//     them); "local" is the 5GPN-X spelling of the direct egress and
//     canonicalises to direct, and proxy:local / proxy:DIRECT to
//     proxy:DIRECT.
package rules

import (
	"fmt"
	"net/netip"
	"strings"
)

// NormalizeOptions configures NormalizeLine.
type NormalizeOptions struct {
	// KnownSet, when non-nil, reports whether a RULE-SET/GEOIP
	// value names a set that exists (loaded or configured). Nil
	// skips the check; set loading validates later (ParseTable's
	// resolve step, the engine's finishRule).
	KnownSet func(kind Kind, value string) bool
	// ExitCanonical, when non-nil, resolves a bare exit name to
	// its canonical name (case-insensitive; display names allowed
	// when the resolver knows them). Unknown names are rejected.
	// Nil accepts bare exit names as written; the dial fails
	// closed on an unknown exit.
	ExitCanonical func(name string) (string, bool)
	// ExitNames lists the canonical exit names for the
	// unknown-exit error; empty omits the list.
	ExitNames []string
}

// ruleKinds are the supported rule types (5gpn-next ruleKinds).
// FINAL/MATCH are not among them.
var ruleKinds = []Kind{Domain, DomainSuffix, DomainKeyword, IPCIDR, GEOIP, RuleSet}

// NormalizeLine validates one rule line and returns its canonical
// form. Comments and blank lines are not rules (the caller skips
// them); FINAL/MATCH lines are rejected.
func NormalizeLine(line string, opts NormalizeOptions) (string, error) {
	parts := strings.Split(strings.TrimSpace(line), ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	if len(parts) == 4 && strings.EqualFold(parts[3], "no-resolve") {
		parts = parts[:3]
	}
	// A FINAL line is two parts; the write path (SetRules/AddRule)
	// canonicalises it here so the file stays canonical, while
	// ParseTable still owns the "FINAL must be last" check.
	if len(parts) == 2 && (strings.EqualFold(parts[0], "FINAL") || strings.EqualFold(parts[0], "MATCH")) {
		if parts[1] == "" {
			return "", fmt.Errorf("FINAL needs exactly one action")
		}
		act, err := CanonicalAction(parts[1], opts)
		if err != nil {
			return "", err
		}
		return "FINAL," + act, nil
	}
	if len(parts) != 3 {
		return "", fmt.Errorf("format should be TYPE,VALUE,ACTION, e.g. DOMAIN-SUFFIX,openai.com,proxy")
	}
	kind, val, act := Kind(strings.ToUpper(parts[0])), parts[1], parts[2]
	if kind == IPCIDR6 {
		kind = IPCIDR
	}
	if kind == "RULESET" {
		kind = RuleSet
	}
	if kind == GEOSITE {
		// 5gpn-next has no GEOSITE kind: the community lists are
		// RULE-SETs by name, loaded from the same MetaCubeX text
		// lists.
		kind = RuleSet
	}
	switch kind {
	case Final, "MATCH":
		return "", fmt.Errorf("the default exit is switched in the exit list; writing it as a rule never takes effect")
	}
	known := false
	for _, k := range ruleKinds {
		known = known || k == kind
	}
	if !known {
		var names []string
		for _, k := range ruleKinds {
			names = append(names, string(k))
		}
		return "", fmt.Errorf("unsupported type %q, available: %s", parts[0], strings.Join(names, " · "))
	}
	if val == "" || strings.ContainsAny(val, " \t") {
		return "", fmt.Errorf("rule value must not be empty or contain spaces")
	}

	switch kind {
	case Domain, DomainSuffix:
		val = strings.TrimSuffix(strings.ToLower(val), ".")
		if kind == DomainSuffix {
			val = strings.TrimPrefix(strings.TrimPrefix(val, "*"), ".")
		}
		if !ValidDomain(val) {
			return "", fmt.Errorf("domain %q is invalid", parts[1])
		}
	case DomainKeyword:
		val = strings.ToLower(val)
	case IPCIDR:
		p, err := netip.ParsePrefix(val)
		if err != nil {
			a, aerr := netip.ParseAddr(val)
			if aerr != nil {
				return "", fmt.Errorf("IP range %q is invalid", val)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		val = p.Masked().String()
	case GEOIP:
		val = strings.ToUpper(val)
		if val != "CN" {
			return "", fmt.Errorf("no GEOIP %s data; only CN is supported", val)
		}
		if opts.KnownSet != nil && !opts.KnownSet(kind, val) {
			return "", fmt.Errorf("no GEOIP %s data; only CN is supported", val)
		}
	case RuleSet:
		if opts.KnownSet != nil && !opts.KnownSet(kind, val) {
			return "", fmt.Errorf("rule set %q does not exist", val)
		}
	}

	action, err := CanonicalAction(act, opts)
	if err != nil {
		return "", err
	}
	return string(kind) + "," + val + "," + action, nil
}

// CanonicalAction canonicalises a rule action to direct / block /
// proxy / proxy:<Exit> (5gpn-next normalizeActionLocked). A bare
// exit name means proxy to that exit.
func CanonicalAction(act string, opts NormalizeOptions) (string, error) {
	switch strings.ToLower(strings.TrimSpace(act)) {
	case "direct", "local", "dir", "direct-out":
		return "direct", nil
	case "block", "reject", "reject-drop":
		return "block", nil
	case "proxy", "":
		return "proxy", nil
	}
	name, prefixed := strings.TrimSpace(act), false
	if len(act) > 6 && strings.EqualFold(act[:6], "proxy:") {
		name, prefixed = strings.TrimSpace(act[6:]), true
	}
	if name == "" {
		return "", fmt.Errorf("action %q is invalid; available: direct · block · proxy · proxy:<exit>", act)
	}
	// The direct egress as a proxy target: proxy:DIRECT means "via
	// the gateway, dialled out direct" — a proxy decision, not a
	// direct one (P1).
	if strings.EqualFold(name, "direct") || strings.EqualFold(name, "local") {
		return "proxy:DIRECT", nil
	}
	if opts.ExitCanonical != nil {
		canonical, ok := opts.ExitCanonical(name)
		if !ok {
			return "", unknownExitError(name, prefixed, opts.ExitNames)
		}
		return "proxy:" + canonical, nil
	}
	return "proxy:" + name, nil
}

func unknownExitError(name string, prefixed bool, names []string) error {
	avail := ""
	if len(names) > 0 {
		avail = ", available: " + strings.Join(names, " · ")
	}
	if prefixed {
		return fmt.Errorf("exit %s does not exist%s", name, avail)
	}
	return fmt.Errorf("action %q is invalid; available: direct · block · proxy · proxy:<exit>%s", name, avail)
}

// ValidDomain reports whether s is a usable domain value
// (5gpn-next validDomain).
func ValidDomain(s string) bool {
	if s == "" || len(s) > 253 || strings.HasPrefix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '.', r == '_':
		case r > 127:
		default:
			return false
		}
	}
	return true
}

// SplitCanonical splits a canonical "TYPE,VALUE,ACTION" line.
func SplitCanonical(line string) (kind Kind, value, action string, err error) {
	parts := strings.Split(strings.TrimSpace(line), ",")
	if len(parts) != 3 {
		return "", "", "", fmt.Errorf("rule needs TYPE,VALUE,ACTION")
	}
	return Kind(strings.ToUpper(strings.TrimSpace(parts[0]))), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2]), nil
}
