// Package policy: single decision engine (P1 of the 5gpn-next rewrite).
//
// DoT, the TCP takeover gateway and the QUIC takeover server all decide
// through this Engine. It replaces the two old decision systems (the
// DNS text-table Decide in internal/dns and the gateway-only rule
// table): one ordered first-match chain, one set of named rule sets.
//
// The historical Action contract is preserved: Decision.Action is
// "DIRECT", "REJECT", or an exit name (a proxy decision). Egress
// mirrors the exit name for proxy decisions; Index distinguishes an
// explicit rule hit (>= 0) from falling through to FINAL (-1).
//
// There is no mode short-circuit: the engine always runs the full
// chain (custom rules -> app overrides -> domestic direct fallback
// -> FINAL/default exit). The default exit only catches traffic that
// matched nothing else; it never overrides an explicit rule.
package policy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/apps"
	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/dns"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/rules"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// ErrNoIPv6 is the fail-fast error for a public IPv6 literal target
// when the egress has no IPv6 (prefer_ipv4): the caller drops the
// connection immediately so Happy Eyeballs falls back to IPv4
// instead of waiting out a dial timeout.
var ErrNoIPv6 = errors.New("no IPv6 egress (prefer_ipv4)")

// RuleKind is a rule type.
type RuleKind string

const (
	KindDomain        RuleKind = "DOMAIN"
	KindDomainSuffix  RuleKind = "DOMAIN-SUFFIX"
	KindDomainKeyword RuleKind = "DOMAIN-KEYWORD"
	KindIPCIDR        RuleKind = "IP-CIDR"
	KindRuleSet       RuleKind = "RULE-SET"
	KindGeoIP         RuleKind = "GEOIP"
	KindFinal         RuleKind = "FINAL"
)

// Rule is one ordered rule for Engine.AddRule. Action is the resolved
// target: "DIRECT", "REJECT", or an exit name; the bare "proxy" token
// is filled with the engine's default egress at AddRule time.
// AppKey scopes the rule to one app override ("" = any caller).
// Raw is the rule line as written ("KIND,VALUE,TARGET"); it becomes
// Decision.Rule, preserving the historical format.
type Rule struct {
	Kind   RuleKind
	Value  string
	Action string
	Egress string
	AppKey string
	Raw    string
}

// engineRule is the compiled form of a Rule.
type engineRule struct {
	Kind        RuleKind
	Value       string
	Action      string // resolved: DIRECT / REJECT / exit name
	Egress      string
	AppKey      string
	domains     *ruleset.DomainSet
	cidrs       *ruleset.CIDRSet
	prefix      netip.Prefix
	hasPfx      bool
	privateOnly bool
	matchVal    string
	dotSuffix   string
	desc        string
	err         error // unresolvable target: match reports it instead of falling through
}

// Engine holds the ordered rule list and the named rule sets.
type Engine struct {
	mu    sync.RWMutex
	rules []engineRule
	final Decision
	// configuredFinal is the FINAL as configured on disk, before the
	// DomesticRulesReady safety valve may have fallen it back.
	configuredFinal Decision
	finalFallback   bool

	domainSets map[string]*ruleset.DomainSet
	cidrSets   map[string]*ruleset.CIDRSet

	// egressHasV6 decides whether public IPv6 literal targets fail
	// fast. Defaults to true (unknown capability = do not fail);
	// SetEgressHasV6(false) opts into prefer_ipv4 fail-fast.
	egressHasV6 bool
	// defaultEgress fills bare "proxy" actions (the current default
	// foreign exit, or "DIRECT" when there is none).
	defaultEgress string

	// exitExists validates exit names for bare-name actions; nil
	// accepts any name (the gateway fail-closed drop still guards
	// unknown exits at dial time).
	exitExists func(string) bool
	// exitCanonical resolves a bare exit name (case-insensitive,
	// display names allowed) to its canonical name; nil accepts
	// names as written. Set by Compile from cfg.Egress.
	exitCanonical func(string) (string, bool)

	// ECS subnet attached to domestic (local) DNS queries
	// (mosdns semantics, kept: 139.226.48.1 by default). The Go
	// resolver used by resolve() cannot emit EDNS0 ECS, so this is
	// retained as an engine option for the DNS layer (P4) to apply
	// on its upstream queries.
	ecsSubnet string

	resolveMu    sync.RWMutex
	resolveCache map[string]resolveEntry
	resolveSlots chan struct{}
	resolver     *net.Resolver
	upstreamSeq  atomic.Uint32

	logf func(format string, args ...any)
}

type resolveEntry struct {
	addrs  []netip.Addr
	expire time.Time
}

// NewEmpty returns an engine with a DIRECT final and no rules. Prefer
// Compile for the full chain (builtins + user rules + FINAL).
func NewEmpty() *Engine {
	return &Engine{
		final:           Decision{Action: string(ActionDirect), Rule: "FINAL", Index: -1},
		configuredFinal: Decision{Action: string(ActionDirect), Rule: "FINAL", Index: -1},
		defaultEgress:   string(ActionDirect),
		domainSets:      make(map[string]*ruleset.DomainSet),
		cidrSets:        make(map[string]*ruleset.CIDRSet),
		resolveCache:    make(map[string]resolveEntry),
		resolveSlots:    make(chan struct{}, 32),
		egressHasV6:     true,
		logf:            log.Printf,
	}
}

func (e *Engine) log(format string, args ...any) {
	if e.logf != nil {
		e.logf(format, args...)
	}
}

// SetLogf replaces the diagnostic logger (nil silences it).
func (e *Engine) SetLogf(f func(format string, args ...any)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.logf = f
}

// SetECS records the ECS subnet for domestic DNS queries.
func (e *Engine) SetECS(subnet string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ecsSubnet = strings.TrimSpace(subnet)
}

// ECS returns the configured ECS subnet ("" = none).
func (e *Engine) ECS() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.ecsSubnet
}

// SetDNSUpstream specifies the upstream DNS used for the GEOIP
// fallback resolution (e.g. "223.5.5.5:53"), round-robin, 300ms dial
// timeout, PreferGo.
func (e *Engine) SetDNSUpstream(upstreams []string) {
	var clean []string
	for _, u := range upstreams {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(u); err != nil {
			u = net.JoinHostPort(u, "53")
		}
		clean = append(clean, u)
	}
	if len(clean) == 0 {
		return
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			idx := int(e.upstreamSeq.Add(1)-1) % len(clean)
			d := net.Dialer{Timeout: 300 * time.Millisecond}
			return d.DialContext(ctx, network, clean[idx])
		},
	}
	e.mu.Lock()
	e.resolver = r
	e.mu.Unlock()
}

// SetEgressHasV6 declares whether the egress has IPv6.
func (e *Engine) SetEgressHasV6(v bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.egressHasV6 = v
}

// EgressHasV6 returns the egress IPv6 capability.
func (e *Engine) EgressHasV6() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.egressHasV6
}

// RegisterDomainSet registers a domain rule set for RULE-SET / GEOSITE.
func (e *Engine) RegisterDomainSet(name string, ds *ruleset.DomainSet) {
	if ds == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.domainSets[name] = ds
}

// RegisterCIDRSet registers a CIDR rule set for RULE-SET / GEOIP.
func (e *Engine) RegisterCIDRSet(name string, cs *ruleset.CIDRSet) {
	if cs == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cidrSets[name] = cs
}

// registerSet registers both sides of a loaded ruleset.Set under name.
func (e *Engine) registerSet(name string, s *ruleset.Set) {
	if s == nil {
		return
	}
	if s.HasDomain() {
		e.RegisterDomainSet(name, s.DomainSet())
	}
	if s.HasIP() {
		e.RegisterCIDRSet(name, s.CIDRSet())
	}
}

// SetFinal sets the fallback decision from a canonical action
// ("direct" / "block" / "proxy" / "proxy:<Exit>"). FINAL only
// handles traffic that matched no rule.
func (e *Engine) SetFinal(action string) {
	act, eg := parseFinalAction(action)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.setFinalLocked(act, eg)
}

// parseFinalAction normalises a FINAL action to the decision shape
// Compile stores: a named exit becomes (name, name), a bare proxy
// or proxy:DIRECT becomes (DIRECT, ""), direct/block stay
// (DIRECT, "") / (REJECT, ""). (FINAL is the fallback, not a rule,
// so it never carries a proxy decision itself.)
func parseFinalAction(raw string) (string, string) {
	act, eg := parseAction(raw)
	if act == string(ActionProxy) {
		if eg == "" || eg == string(ActionDirect) {
			return string(ActionDirect), ""
		}
		return eg, eg
	}
	return act, eg
}

func (e *Engine) setFinalLocked(a string, egressName string) {
	e.final = Decision{Action: a, Egress: egressName, Rule: "FINAL", Index: -1}
	e.configuredFinal = e.final
	e.finalFallback = false
}

// Final returns the current runtime fallback decision.
func (e *Engine) Final() Decision {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.final
}

// ConfiguredFinal returns the FINAL as configured on disk (before
// any safety-valve fallback).
func (e *Engine) ConfiguredFinal() Decision {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.configuredFinal
}

// FinalWasFallback reports whether the safety valve fell FINAL back
// to DIRECT because the domestic rules were not ready.
func (e *Engine) FinalWasFallback() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.finalFallback
}

// DomainSetLen returns the size of a named domain set (0 if unregistered).
func (e *Engine) DomainSetLen(name string) int {
	e.mu.RLock()
	ds := e.domainSets[name]
	e.mu.RUnlock()
	if ds == nil {
		return 0
	}
	return ds.Len()
}

// CIDRSetLen returns the size of a named CIDR set (0 if unregistered).
func (e *Engine) CIDRSetLen(name string) int {
	e.mu.RLock()
	cs := e.cidrSets[name]
	e.mu.RUnlock()
	if cs == nil {
		return 0
	}
	return cs.Len()
}

// DomainSetMatch reports whether host hits a named domain set.
func (e *Engine) DomainSetMatch(name, host string) bool {
	e.mu.RLock()
	ds := e.domainSets[name]
	e.mu.RUnlock()
	return ds != nil && ds.Match(host)
}

// DomesticRulesReady reports whether both domestic fallbacks are
// loaded and non-empty. An empty set counts as not ready.
func (e *Engine) DomesticRulesReady() bool {
	e.mu.RLock()
	ds := e.domainSets["cn-domain"]
	cs := e.cidrSets["geoip:cn"]
	e.mu.RUnlock()
	return ds != nil && ds.Len() > 0 && cs != nil && cs.Len() > 0
}

// ReferencedExits returns the named exits the compiled rules and
// FINAL point at (sorted, de-duplicated), for pre-starting their
// bridges. DIRECT / REJECT are not exits.
func (e *Engine) ReferencedExits() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		if name == "" || name == string(ActionDirect) || name == string(ActionBlock) {
			return
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, r := range e.rules {
		add(r.Egress)
	}
	add(e.final.Egress)
	sort.Strings(out)
	return out
}

// AddRule appends one rule; order is priority. A FINAL rule sets the
// final instead of entering the list. Unresolvable targets are kept
// as error rules: matching one reports Decision.Err (fail-closed)
// instead of silently falling through.
func (e *Engine) AddRule(r Rule) error {
	if r.Kind == KindFinal {
		e.SetFinal(r.Action)
		return nil
	}
	er, err := e.compileRule(r)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules = append(e.rules, er)
	return nil
}

func (e *Engine) compileRule(r Rule) (engineRule, error) {
	er := engineRule{Kind: r.Kind, Value: r.Value, AppKey: r.AppKey, desc: r.Raw}
	if er.desc == "" {
		er.desc = string(r.Kind) + "," + r.Value
	}
	// Resolve the action: direct / block / proxy spellings, or a
	// bare exit name. Actions are canonicalised at write time
	// (rules.NormalizeLine), so a bare name here is either a
	// known exit or a hand-built Rule; an unknown name becomes
	// an error rule (fail-closed at match time) instead of
	// silently falling through to FINAL.
	act := strings.TrimSpace(r.Action)
	eg := strings.TrimSpace(r.Egress)
	if eg == "" && strings.HasPrefix(strings.ToLower(act), "proxy:") {
		eg = strings.TrimSpace(act[len("proxy:"):])
		act = string(ActionProxy)
	}
	if act != "" && act != string(ActionDirect) && act != string(ActionBlock) && act != string(ActionProxy) {
		// A bare exit name: resolve it case-insensitively
		// (display names allowed) when the engine knows the
		// exits; an unknown name is an error rule.
		if canonical, ok := e.canonicalExitLocked(act); ok {
			act = canonical
		} else if e.exitExistsLocked(act) {
			// Known as written (case-sensitive match).
		} else {
			er.Action, er.Egress = "", ""
			er.desc = r.Raw
			if er.desc == "" {
				er.desc = string(r.Kind) + "," + r.Value
			}
			er.err = fmt.Errorf("rule %q references unknown exit %q", er.desc, act)
			return e.finishRule(er, r)
		}
	}
	switch strings.ToLower(act) {
	case "direct", "local", "dir", "direct-out":
		er.Action, er.Egress = string(ActionDirect), ""
	case "block", "reject", "reject-drop":
		er.Action, er.Egress = string(ActionBlock), ""
	case "proxy", "":
		// P1 (5gpn-next): a bare proxy stays a proxy decision,
		// even when the egress it resolves to is DIRECT. Proxy
		// and direct are two different decisions in DoT: proxy
		// synthesises the gateway IP (the phone must go through
		// the gateway), direct answers the real IP (the phone
		// connects itself). Folding proxy into DIRECT here made
		// DoT hand GoogleFix domains' real IPs to the phone,
		// which then direct-connected from the cellular network
		// and bypassed the gateway entirely. The gateway dials
		// a proxy decision with Egress DIRECT straight out
		// (pickDialer), so the traffic still leaves direct —
		// it just goes through the gateway to do so.
		if eg == "" {
			eg = e.defaultEgressLocked()
		}
		if eg == "" || strings.EqualFold(eg, string(ActionDirect)) {
			er.Action, er.Egress = string(ActionProxy), string(ActionDirect)
		} else if canonical, ok := e.canonicalExitLocked(eg); ok {
			er.Action, er.Egress = canonical, canonical
		} else if e.exitExistsLocked(eg) {
			er.Action, er.Egress = eg, eg
		} else {
			er.Action, er.Egress = "", ""
			er.err = fmt.Errorf("rule %q references unknown exit %q", er.desc, eg)
			return e.finishRule(er, r)
		}
	default:
		// Already a resolved exit name (or DIRECT/REJECT).
		if act == string(ActionDirect) || act == string(ActionBlock) {
			er.Action, er.Egress = act, ""
		} else {
			er.Action, er.Egress = act, act
		}
	}
	return e.finishRule(er, r)
}

func (e *Engine) defaultEgressLocked() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.defaultEgress
}

// canonicalExitLocked resolves a bare exit name case-insensitively
// (display names allowed when the engine knows them); ok=false
// when the engine has no resolver (names pass through as written).
func (e *Engine) canonicalExitLocked(name string) (string, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.exitCanonical == nil {
		return "", false
	}
	return e.exitCanonical(name)
}

// exitExistsLocked reports whether name is a known exit. A nil
// resolver accepts any name (the gateway fail-closed drop still
// guards unknown exits at dial time).
func (e *Engine) exitExistsLocked(name string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.exitExists == nil {
		return true
	}
	return e.exitExists(name)
}

// finishRule validates the rule value and pre-computes match state.
func (e *Engine) finishRule(er engineRule, r Rule) (engineRule, error) {
	switch er.Kind {
	case KindIPCIDR:
		p, err := netip.ParsePrefix(er.Value)
		if err != nil {
			return engineRule{}, fmt.Errorf("IP-CIDR %q: %w", er.Value, err)
		}
		er.prefix = p.Masked()
		er.hasPfx = true
		er.privateOnly = isPrivateOrReservedPrefix(er.prefix)
	case KindRuleSet:
		e.mu.RLock()
		ds, okD := e.domainSets[er.Value]
		cs, okC := e.cidrSets[er.Value]
		e.mu.RUnlock()
		if !okD && !okC {
			return engineRule{}, fmt.Errorf("RULE-SET %q not registered", er.Value)
		}
		er.domains, er.cidrs = ds, cs
	case KindGeoIP:
		e.mu.RLock()
		cs, ok := e.cidrSets["geoip:"+strings.ToLower(er.Value)]
		e.mu.RUnlock()
		if !ok {
			return engineRule{}, fmt.Errorf("GEOIP %q not registered", er.Value)
		}
		er.cidrs = cs
	case KindDomain:
		if er.Value == "" {
			return engineRule{}, fmt.Errorf("%s rule value is empty", er.Kind)
		}
		er.matchVal = strings.ToLower(strings.TrimSuffix(er.Value, "."))
	case KindDomainSuffix:
		if er.Value == "" {
			return engineRule{}, fmt.Errorf("%s rule value is empty", er.Kind)
		}
		v := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(er.Value, "."), "."))
		if v == "" {
			return engineRule{}, fmt.Errorf("%s rule value is empty", er.Kind)
		}
		er.matchVal = v
		er.dotSuffix = "." + v
	case KindDomainKeyword:
		if er.Value == "" {
			return engineRule{}, fmt.Errorf("%s rule value is empty", er.Kind)
		}
		er.matchVal = strings.ToLower(er.Value)
	default:
		return engineRule{}, fmt.Errorf("unknown rule kind %q", er.Kind)
	}
	er.desc = r.Raw
	if er.desc == "" {
		er.desc = string(er.Kind) + "," + er.Value
	}
	_ = r
	return er, nil
}

// Len returns the rule count.
func (e *Engine) Len() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.rules)
}

// Target is one destination to decide on.
type Target struct {
	Host   string // domain or IP literal (no port)
	Port   int
	AppKey string // app override scope ("" = none)
	addr   netip.Addr
	isIP   bool
}

// ParseTarget parses "host:port"; a bare host defaults to port 443.
func ParseTarget(hostport string) (Target, error) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		host = strings.Trim(hostport, "[]")
		portStr = "443"
	}
	port := 443
	if p, err := strconv.Atoi(portStr); err == nil && p > 0 && p <= 65535 {
		port = p
	} else if p, err := net.LookupPort("tcp", portStr); err == nil {
		port = p
	}
	return TargetFromHostPort(host, port), nil
}

// TargetFromHostPort builds a Target from a separated host and port.
func TargetFromHostPort(host string, port int) Target {
	clean := strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if port <= 0 || port > 65535 {
		port = 443
	}
	t := Target{Host: clean, Port: port}
	if a, err := netip.ParseAddr(clean); err == nil {
		t.addr = a.Unmap()
		t.isIP = true
	}
	return t
}

// TargetFromHostPortApp is TargetFromHostPort with an app-override scope.
func TargetFromHostPortApp(host string, port int, appKey string) Target {
	t := TargetFromHostPort(host, port)
	t.AppKey = appKey
	return t
}

// IsIP reports a bare-IP target (no domain to match).
func (t Target) IsIP() bool { return t.isIP }

// Addr returns the IP literal address.
func (t Target) Addr() netip.Addr { return t.addr }

// MatchTarget is the pure ordered first-match decision for a
// Target (no DNS). Use MatchContext when IP-CIDR/GEOIP rules must
// also apply to domains.
func (e *Engine) MatchTarget(t Target) Decision {
	return e.matchResolved(t, nil)
}

// Match is the historical Match(appKey, domain) entry point: an IP
// literal goes through the IP chain, a domain through MatchTarget.
func (e *Engine) Match(appKey, domain string) Decision {
	if ip, err := netip.ParseAddr(strings.Trim(domain, "[]")); err == nil {
		return e.MatchIP(appKey, ip)
	}
	return e.MatchTarget(TargetFromHostPortApp(domain, 443, appKey))
}

// MatchApp is Match with an explicit name.
func (e *Engine) MatchApp(appKey, domain string) Decision { return e.Match(appKey, domain) }

// MatchIP is Match for an IP literal.
func (e *Engine) MatchIP(appKey string, ip netip.Addr) Decision {
	t := Target{Host: ip.String(), Port: 443, AppKey: appKey, addr: ip.Unmap(), isIP: true}
	return e.matchResolved(t, nil)
}

// MatchDomainShortCircuit decides a domain target without DNS when
// the decision is already unique: the first matching domain rule is
// hit before any non-private public IP/GEOIP rule could change it.
// It returns ok=false when resolution is needed.
func (e *Engine) MatchDomainShortCircuit(t Target) (Decision, bool) {
	if t.isIP || t.Host == "" {
		return Decision{}, false
	}
	e.mu.RLock()
	rules := e.rules
	e.mu.RUnlock()
	for i := range rules {
		r := &rules[i]
		if r.matchesDomainOnly(t.Host) {
			return e.decisionFor(r, i), true
		}
		if r.needsResolvedIP() {
			return Decision{}, false
		}
	}
	return Decision{}, false
}

// Decide implements dns.Decider: one domain through MatchContext,
// mapped onto the dns.Decision subset (the dns package cannot import
// this one — policy -> rules -> dns would cycle — so the interface
// lives there).
func (e *Engine) Decide(ctx context.Context, host string, port int) dns.Decision {
	d := e.MatchContext(ctx, TargetFromHostPort(host, port))
	return toDNSDecision(d)
}

// ShortCircuit implements dns.Decider.ShortCircuit: the pure-domain
// short-circuit decision, mapped onto the dns.Decision subset.
func (e *Engine) ShortCircuit(host string, port int) (dns.Decision, bool) {
	d, ok := e.MatchDomainShortCircuit(TargetFromHostPort(host, port))
	if !ok {
		return dns.Decision{}, false
	}
	return toDNSDecision(d), true
}

// DecideResolved implements dns.Decider.DecideResolved: decide with
// caller-supplied addresses (DoT's real upstream answer), mapped
// onto the dns.Decision subset.
func (e *Engine) DecideResolved(host string, port int, addrs []netip.Addr) dns.Decision {
	d := e.MatchResolved(TargetFromHostPort(host, port), addrs)
	return toDNSDecision(d)
}

func toDNSDecision(d Decision) dns.Decision {
	return dns.Decision{Action: d.Action, Egress: d.Egress, Index: d.Index, Rule: d.Rule, Err: d.Err}
}

// MatchContext short-circuits on pure domain rules, otherwise
// resolves the domain (350ms, bounded) and decides with the
// resolved addresses. Resolution failure falls back to pure domain
// rules.
func (e *Engine) MatchContext(ctx context.Context, t Target) Decision {
	if t.isIP || t.Host == "" {
		return e.MatchTarget(t)
	}
	if dec, ok := e.MatchDomainShortCircuit(t); ok {
		return dec
	}
	addrs := FilterDNSPoisonForTakeover(t.Host, e.resolve(ctx, t.Host))
	return e.MatchResolved(t, addrs)
}

// MatchResolved decides with caller-supplied addresses (e.g. DoT's
// real upstream answer), avoiding a second resolution.
func (e *Engine) MatchResolved(t Target, addrs []netip.Addr) Decision {
	return e.matchResolved(t, normalizeAddrs(addrs))
}

func (e *Engine) matchResolved(t Target, addrs []netip.Addr) Decision {
	if t.isIP && t.addr.Is6() && !e.EgressHasV6() && !t.addr.IsPrivate() &&
		!t.addr.IsLoopback() && !t.addr.IsLinkLocalUnicast() && !t.addr.IsUnspecified() {
		return Decision{Err: ErrNoIPv6, Rule: "ipv6-no-egress", Index: -1}
	}
	e.mu.RLock()
	rules := e.rules
	final := e.final
	e.mu.RUnlock()
	for i := range rules {
		r := &rules[i]
		// P2 (5gpn-next): app rules are global ordered rules,
		// not scoped to an AppKey. The data plane (gateway /
		// QUIC / DoT) never passes an AppKey, so scoping them
		// made every app rule unreachable in production. An
		// IP-literal target has no app to attribute it to
		// (5gpn-next has no per-app fallback for IP literals):
		// it runs BuiltinPre -> GEOIP -> FINAL like any other
		// unmatched IP.
		if !r.matches(t, addrs) {
			continue
		}
		return e.decisionFor(r, i)
	}
	return final
}

func (e *Engine) decisionFor(r *engineRule, i int) Decision {
	if r.err != nil {
		return Decision{Rule: r.desc, Err: r.err, Index: i}
	}
	return Decision{Action: r.Action, Egress: r.Egress, Rule: r.desc, Index: i}
}

func (e *Engine) resolve(ctx context.Context, host string) []netip.Addr {
	now := time.Now()
	e.resolveMu.RLock()
	cached, ok := e.resolveCache[host]
	e.resolveMu.RUnlock()
	if ok && now.Before(cached.expire) {
		return append([]netip.Addr(nil), cached.addrs...)
	}
	// At peak load, do not queue: fall back to domain rules / FINAL.
	select {
	case e.resolveSlots <- struct{}{}:
		defer func() { <-e.resolveSlots }()
	default:
		return nil
	}
	e.mu.RLock()
	res := e.resolver
	e.mu.RUnlock()
	if res == nil {
		res = net.DefaultResolver
	}
	rctx, cancel := context.WithTimeout(ctx, 350*time.Millisecond)
	defer cancel()
	addrs, err := res.LookupNetIP(rctx, "ip", host)
	addrs = normalizeAddrs(addrs)
	ttl := 5 * time.Minute
	if err != nil || len(addrs) == 0 {
		addrs = nil
		ttl = 30 * time.Second
	}
	e.resolveMu.Lock()
	if len(e.resolveCache) >= 4096 {
		for key, item := range e.resolveCache {
			if now.After(item.expire) {
				delete(e.resolveCache, key)
			}
		}
		for key := range e.resolveCache {
			if len(e.resolveCache) < 3072 {
				break
			}
			delete(e.resolveCache, key)
		}
	}
	e.resolveCache[host] = resolveEntry{addrs: append([]netip.Addr(nil), addrs...), expire: now.Add(ttl)}
	e.resolveMu.Unlock()
	return addrs
}

func normalizeAddrs(in []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(in))
	seen := make(map[netip.Addr]struct{}, len(in))
	for _, a := range in {
		if !a.IsValid() {
			continue
		}
		a = a.Unmap()
		if _, ok := seen[a]; ok {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	return out
}

func isPrivateOrReservedPrefix(p netip.Prefix) bool {
	a := p.Masked().Addr().Unmap()
	if !a.IsValid() {
		return false
	}
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified()
}

// FilterDNSPoisonForTakeover drops loopback/unspecified/private/
// link-local addresses a local DNS returned for a public domain
// (carrier hijack / GFW DNS poisoning), so an unknown foreign domain
// cannot hit the top private-network direct rule and die at the
// egress. "localhost" is exempt.
func FilterDNSPoisonForTakeover(host string, addrs []netip.Addr) []netip.Addr {
	if len(addrs) == 0 || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return addrs
	}
	hasPoison := false
	for _, a := range addrs {
		u := a.Unmap()
		if !u.IsValid() || u.IsLoopback() || u.IsUnspecified() || u.IsPrivate() || u.IsLinkLocalUnicast() {
			hasPoison = true
			break
		}
	}
	if !hasPoison {
		return addrs
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		u := a.Unmap()
		if !u.IsValid() || u.IsLoopback() || u.IsUnspecified() || u.IsPrivate() || u.IsLinkLocalUnicast() {
			continue
		}
		out = append(out, u)
	}
	return out
}

// RealIPForClient reports whether DoT may answer a direct decision
// with the real upstream IP: only an explicit direct hit (a rule,
// Index >= 0). A FINAL direct (Index == -1) must be synthesised to
// the gateway IP, because its meaning is "unmatched foreign traffic
// leaves via the gateway's public IP" — handing the phone the real
// IP would make it connect directly from the cellular network and
// fail.
func RealIPForClient(d Decision) bool {
	return d.IsDirect() && d.Err == nil && d.Index >= 0
}

func (r *engineRule) needsResolvedIP() bool {
	switch r.Kind {
	case KindIPCIDR:
		return r.hasPfx && !r.privateOnly
	case KindGeoIP:
		return r.cidrs != nil
	case KindRuleSet:
		return r.cidrs != nil
	}
	return false
}

func (r *engineRule) matchesDomainOnly(host string) bool {
	switch r.Kind {
	case KindDomain:
		v := r.matchVal
		if v == "" {
			v = strings.ToLower(r.Value)
		}
		return host == v
	case KindDomainSuffix:
		v := r.matchVal
		if v == "" {
			v = strings.ToLower(strings.TrimPrefix(r.Value, "."))
			return host == v || strings.HasSuffix(host, "."+v)
		}
		return host == v || strings.HasSuffix(host, r.dotSuffix)
	case KindDomainKeyword:
		v := r.matchVal
		if v == "" {
			v = strings.ToLower(r.Value)
		}
		return strings.Contains(host, v)
	case KindRuleSet:
		return r.domains != nil && r.domains.Match(host)
	}
	return false
}

func (r *engineRule) matches(t Target, resolved []netip.Addr) bool {
	matchAddr := func(fn func(netip.Addr) bool) bool {
		if t.isIP && fn(t.addr) {
			return true
		}
		for _, a := range resolved {
			if fn(a) {
				return true
			}
		}
		return false
	}
	switch r.Kind {
	case KindDomain, KindDomainSuffix, KindDomainKeyword:
		return !t.isIP && r.matchesDomainOnly(t.Host)
	case KindIPCIDR:
		return r.hasPfx && matchAddr(r.prefix.Contains)
	case KindGeoIP:
		return r.cidrs != nil && matchAddr(r.cidrs.Match)
	case KindRuleSet:
		if !t.isIP && r.domains != nil && r.domains.Match(t.Host) {
			return true
		}
		return r.cidrs != nil && matchAddr(r.cidrs.Match)
	}
	return false
}

// parseAction parses a rule action field ("direct", "block",
// "proxy", "proxy:<exit>", "<exit>") into a resolved action and an
// egress name. A bare exit name is a proxy to that exit (5gpn-next
// parseAction); "local" is the 5GPN-X spelling of the direct
// egress. Actions are canonicalised at write time
// (rules.NormalizeLine), so this is the compile-time form: a bare
// name that is not a known exit becomes an error rule in
// compileRule instead of silently falling through.
func parseAction(s string) (action, egressName string) {
	s = strings.TrimSpace(s)
	low := strings.ToLower(s)
	switch low {
	case "direct", "local", "dir", "direct-out":
		return string(ActionDirect), ""
	case "block", "reject", "reject-drop":
		return string(ActionBlock), ""
	case "proxy", "":
		return string(ActionProxy), ""
	}
	if strings.HasPrefix(low, "proxy:") {
		// Keep the proxy token: "proxy:DIRECT" is a proxy
		// decision via the direct egress (P1), not a direct
		// decision — compileRule resolves it. A named exit
		// keeps its name as the egress.
		return string(ActionProxy), strings.TrimSpace(s[len("proxy:"):])
	}
	return s, s
}

// ---------------------------------------------------------------------------
// Built-in rules (5gpn-next model, plus the mosdns semantics kept by P1)
// ---------------------------------------------------------------------------

// BuiltinPre is always first: private networks never leave the
// gateway, the client subnet itself is blocked (self-connect), and
// the mosdns APNs exception lives here as a domain-direct rule
// (push.apple.com must never be synthesised). The Gmail mail
// hosts are proxy rules (P4): DoT synthesises them to the gateway
// IP and the gateway dials them out, instead of handing the phone
// their real IPs for a cellular direct connection.
func BuiltinPre() []string {
	return []string{
		"DOMAIN-SUFFIX,push.apple.com,direct",
		"DOMAIN-SUFFIX,imap.gmail.com,proxy",
		"DOMAIN-SUFFIX,smtp.gmail.com,proxy",
		"DOMAIN-SUFFIX,pop.gmail.com,proxy",
		"DOMAIN-SUFFIX,imap.googlemail.com,proxy",
		"DOMAIN-SUFFIX,smtp.googlemail.com,proxy",
		"DOMAIN-SUFFIX,pop.googlemail.com,proxy",
		"IP-CIDR,172.22.0.0/16,block",
		"IP-CIDR,10.0.0.0/8,direct",
		"IP-CIDR,172.16.0.0/12,direct",
		"IP-CIDR,192.168.0.0/16,direct",
		"IP-CIDR,127.0.0.0/8,direct",
		"IP-CIDR,169.254.0.0/16,direct",
		"IP-CIDR,::1/128,direct",
		"IP-CIDR,fc00::/7,direct",
		"IP-CIDR,fe80::/10,direct",
	}
}

// BuiltinDoHBlock blocks the public encrypted-DNS endpoints that
// would bypass the system DNS; it outranks every user rule.
func BuiltinDoHBlock() []string {
	return []string{
		"DOMAIN-SUFFIX,dns.google,block",
		"DOMAIN,dns.google.com,block",
	}
}

// IsBuiltinDoHBlocked reports whether a host hits the DoH block.
func IsBuiltinDoHBlocked(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return host == "dns.google" || strings.HasSuffix(host, ".dns.google") || host == "dns.google.com"
}

// BuiltinGoogleFix pins Google download/CDN domains to the foreign
// egress: they may resolve to Google's China node IPs, and a GEOIP
// direct fallback would send the phone straight at a walled node
// (Play browses, downloads spin forever). It must sit before the
// domestic direct fallback. Bare "proxy" is filled with the current
// default foreign exit by Compile.
func BuiltinGoogleFix() []string {
	return []string{
		"DOMAIN-SUFFIX,dl.google.com,proxy",
		"DOMAIN-SUFFIX,dl.l.google.com,proxy",
		"DOMAIN-SUFFIX,android.clients.google.com,proxy",
		"DOMAIN-SUFFIX,android.l.google.com,proxy",
		"DOMAIN-SUFFIX,gvt1.com,proxy",
		"DOMAIN-SUFFIX,gvt2.com,proxy",
		"DOMAIN-SUFFIX,gvt3.com,proxy",
		"DOMAIN-SUFFIX,ggpht.com,proxy",
		"DOMAIN-SUFFIX,googleapis.com,proxy",
		"DOMAIN-SUFFIX,gstatic.com,proxy",
		"DOMAIN-SUFFIX,googleusercontent.com,proxy",
	}
}

// BuiltinPost is the domestic direct fallback, after user rules and
// before FINAL: cn-domain, then GEOIP,cn as the second net for
// domains missing from the list. The sets are registered by name
// ("cn-domain", "geoip:cn"); when either is missing the rules are
// skipped and the safety valve in Compile applies.
func BuiltinPost() []string {
	return []string{
		"RULE-SET,cn-domain,direct",
		"GEOIP,cn,direct",
	}
}

// ---------------------------------------------------------------------------
// Compilation: BuiltinPre -> DoH block -> user rules -> AppRules ->
// GoogleFix -> BuiltinPost -> FINAL (safety valve on FINAL=proxy)
// ---------------------------------------------------------------------------

// CompileOptions configures Compile.
type CompileOptions struct {
	// Config carries Rules, Apps, Final and the DNS upstreams.
	Config config.Config
	// Table is the resolved rule table (sets attached); when nil,
	// Config.Rules are used instead.
	Table *rules.Table
	// ExitExists validates exit names; nil accepts any name (the
	// gateway fail-closed drop still guards unknown exits).
	ExitExists func(string) bool
	// Sets are extra named rule sets, e.g. "cn-domain" and
	// "geoip:cn" for BuiltinPost (P2 fills these from cfg.RuleSets).
	Sets map[string]*ruleset.Set
	// Logf receives compile warnings; nil means log.Printf.
	Logf func(format string, args ...any)
	// ECS is the domestic-query ECS subnet ("" = none).
	ECS string
}

// Compile builds the single engine for one configuration snapshot.
// It never fails outright: bad lines are logged and skipped, and a
// FINAL that points at a proxy while the domestic rules are not
// ready falls back to DIRECT at runtime (with a severe warning);
// the configured FINAL is kept in ConfiguredFinal and restored by
// the next successful reload.
func Compile(opts CompileOptions) (*Engine, error) {
	eng := NewEmpty()
	if opts.Logf != nil {
		eng.logf = opts.Logf
	}
	eng.exitExists = opts.ExitExists
	if eng.exitExists == nil {
		eng.exitExists = func(name string) bool {
			for _, e := range opts.Config.Egress {
				if e.Name == name {
					return true
				}
			}
			return false
		}
	}
	// Exit-name resolution for rule actions: case-insensitive,
	// display names allowed (5gpn-next normalizeActionLocked).
	// cfg.Egress is the first source; the caller's ExitExists
	// (exits dir / WireGuard configs, which the config may not
	// list) is the fallback, mirroring the old category
	// resolution that accepted any known exit.
	eng.exitCanonical = func(name string) (string, bool) {
		for _, e := range opts.Config.Egress {
			if e.Name == name {
				return e.Name, true
			}
		}
		for _, e := range opts.Config.Egress {
			if strings.EqualFold(e.Name, name) || (e.DisplayName != "" && strings.EqualFold(e.DisplayName, name)) {
				return e.Name, true
			}
		}
		if eng.exitExists(name) {
			return name, true
		}
		return "", false
	}
	if opts.ECS != "" {
		eng.SetECS(opts.ECS)
	} else {
		eng.SetECS("139.226.48.1")
	}
	// D29 (5gpn-next): the engine's GEOIP fallback resolution
	// uses the same domestic upstreams as the DoT race
	// (223.5.5.5 + 119.29.29.29, or the configured local leg).
	// The merged DNS.Upstream list is never used here: on a
	// migrated install it holds only the foreign leg, and a
	// foreign upstream can answer the GEOIP probe with an address
	// that misclassifies the domain.
	if ups := opts.Config.DNS.LocalUpstream; len(ups) > 0 {
		eng.SetDNSUpstream(ups)
	} else {
		eng.SetDNSUpstream(dns.DefaultLocalUpstreams)
	}
	for name, s := range opts.Sets {
		eng.registerSet(name, s)
		if strings.HasPrefix(strings.ToLower(name), "geoip:") {
			// Also register under the bare name for RULE-SET lookups.
			eng.registerSet(strings.TrimPrefix(strings.ToLower(name), "geoip:"), s)
		}
	}
	if opts.Table != nil {
		for _, r := range opts.Table.Rules {
			if r.Set != nil {
				switch r.Kind {
				case rules.GEOIP:
					eng.registerSet("geoip:"+strings.ToLower(r.Value), r.Set)
				default:
					eng.registerSet(r.Value, r.Set)
				}
			}
		}
	}

	// The default foreign egress (fills bare "proxy"): the FINAL
	// target when it is a proxy exit, else DIRECT. A legacy "smart"
	// FINAL (the removed mode) means DIRECT.
	finalRaw := opts.Config.Final
	if opts.Table != nil && opts.Table.Final != "" {
		finalRaw = opts.Table.Final
	}
	if strings.EqualFold(strings.TrimSpace(finalRaw), egress.Smart) {
		finalRaw = string(ActionDirect)
	}
	finalAct, finalEg := parseFinalAction(finalRaw)
	// NOTE: a FINAL naming an unknown exit is NOT rewritten
	// here. 5gpn-next validates the exit at switch time
	// (SwitchEgress), not at load; the safety valve below must
	// keep the configured FINAL intact across a not-ready reload
	// (so the next successful reload restores it), and the
	// gateway's fail-closed drop guards an exit that was deleted
	// after the table was written. Rewriting FINAL to DIRECT at
	// compile time would silently lose the configured exit.
	eng.defaultEgress = finalEg
	if eng.defaultEgress == "" {
		eng.defaultEgress = string(ActionDirect)
	}

	addLine := func(line string) {
		r, err := eng.parseRuleLine(line)
		if err != nil {
			eng.log("policy: skip rule %q: %v", line, err)
			return
		}
		if err := eng.AddRule(r); err != nil {
			eng.log("policy: skip rule %q: %v", line, err)
		}
	}
	for _, line := range BuiltinPre() {
		addLine(line)
	}
	for _, line := range BuiltinDoHBlock() {
		addLine(line)
	}
	if opts.Table != nil {
		for _, tr := range opts.Table.Rules {
			r, err := tableRuleToEngine(tr, eng)
			if err != nil {
				eng.log("policy: skip rule %q: %v", tr.Raw, err)
				continue
			}
			if err := eng.AddRule(r); err != nil {
				eng.log("policy: skip rule %q: %v", tr.Raw, err)
			}
		}
	} else {
		for _, line := range opts.Config.Rules {
			addLine(line)
		}
	}
	// AppRules: one app's core domains + its community lists
	// (RULE-SET,app-<list>), in MatchOrder — specific apps
	// first, Broad apps (whose lists also cover other apps'
	// domains) last, exactly like upstream AppRules. A missing
	// list set only skips that RULE-SET rule (logged); the Core
	// suffix rules still apply, so the app falls back to its
	// built-in domains instead of silently landing on FINAL.
	appKeys := make([]string, 0, len(opts.Config.Apps))
	for _, a := range apps.MatchOrder() {
		if _, ok := opts.Config.Apps[a.Key]; ok {
			appKeys = append(appKeys, a.Key)
		}
	}
	for k := range opts.Config.Apps {
		found := false
		for _, key := range appKeys {
			if key == k {
				found = true
				break
			}
		}
		if !found {
			appKeys = append(appKeys, k)
		}
	}
	for _, key := range appKeys {
		target := opts.Config.Apps[key]
		app, ok := apps.Get(key)
		if !ok {
			continue
		}
		for _, line := range app.Rules(target) {
			r, err := eng.parseRuleLine(line)
			if err != nil {
				continue
			}
			r.AppKey = key
			if err := eng.AddRule(r); err != nil {
				eng.log("policy: skip app rule %q: %v", line, err)
			}
		}
	}
	for _, line := range BuiltinGoogleFix() {
		addLine(line)
	}
	for _, line := range BuiltinPost() {
		addLine(line)
	}

	// FINAL + safety valve. The valve is armed only when the
	// domestic rule sets are part of this deployment: the caller
	// supplied Sets (the production path, where P2 loads
	// cn-domain/geoip:cn), or cfg.RuleSets lists them. A bare
	// New/NewChain without sets keeps the historical FINAL
	// behaviour, so existing callers that never configured domestic
	// sets do not suddenly fall back.
	armed := opts.Sets != nil
	if !armed {
		for _, rs := range opts.Config.RuleSets {
			if rs.Name == "cn-domain" || rs.Name == "geoip:cn" {
				armed = true
				break
			}
		}
	}
	ready := eng.DomesticRulesReady()
	eng.mu.Lock()
	eng.setFinalLocked(finalAct, finalEg)
	if armed && finalAct != string(ActionDirect) && finalAct != string(ActionBlock) && !ready {
		eng.log("policy: SEVERE: domestic direct rules (cn-domain / geoip:cn) are not fully loaded; FINAL at runtime falls back to DIRECT to avoid proxying all domestic traffic (configured FINAL %q is kept and restored on the next successful rules reload)", finalRaw)
		eng.final = Decision{Action: string(ActionDirect), Rule: "FINAL", Index: -1}
		eng.finalFallback = true
	}
	eng.mu.Unlock()
	return eng, nil
}

// parseRuleLine parses one "TYPE,VALUE,ACTION" line through the
// shared normaliser (rules.NormalizeLine, 5gpn-next
// normalizeRuleLocked): the returned Rule carries the canonical
// action, so compileRule only resolves it to (Action, Egress).
// A RULE-SET/GEOIP value must name a set this engine has
// registered; an unregistered set is a parse error and Compile
// skips the line with a log (5gpn-next: a rule whose set is not
// loaded never silently matches nothing).
func (e *Engine) parseRuleLine(line string) (Rule, error) {
	canonical, err := rules.NormalizeLine(line, rules.NormalizeOptions{
		KnownSet:      e.knownSetLocked,
		ExitCanonical: e.exitCanonicalFunc(),
	})
	if err != nil {
		return Rule{}, err
	}
	kind, val, action, err := rules.SplitCanonical(canonical)
	if err != nil {
		return Rule{}, err
	}
	act, eg := parseAction(action)
	return Rule{Kind: RuleKind(kind), Value: val, Action: act, Egress: eg, Raw: canonical}, nil
}

// knownSetLocked reports whether a RULE-SET/GEOIP value names a set
// this engine has registered.
func (e *Engine) knownSetLocked(kind rules.Kind, value string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	switch kind {
	case rules.GEOIP:
		_, ok := e.cidrSets["geoip:"+strings.ToLower(value)]
		return ok
	default:
		if _, ok := e.domainSets[value]; ok {
			return true
		}
		_, ok := e.cidrSets[value]
		return ok
	}
}

// exitCanonicalFunc returns the engine's exit-name resolver (nil
// when the engine does not know the exits).
func (e *Engine) exitCanonicalFunc() func(string) (string, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.exitCanonical
}

// tableRuleToEngine converts one resolved rules.Rule. Its Resolved
// is the canonical action (rules.Compile validated the exit), so
// this is a thin conversion; a missing Resolved (a table built
// without Compile) falls back to the raw Target through
// parseAction, and compileRule turns an unknown exit into an
// error rule.
func tableRuleToEngine(tr rules.Rule, eng *Engine) (Rule, error) {
	kind := RuleKind(tr.Kind)
	switch kind {
	case KindDomain, KindDomainSuffix, KindDomainKeyword, KindIPCIDR, KindRuleSet, KindGeoIP:
	case "RULESET":
		kind = KindRuleSet
	default:
		return Rule{}, fmt.Errorf("unknown rule kind %q", tr.Kind)
	}
	r := Rule{Kind: kind, Value: tr.Value, Raw: tr.Raw}
	action := tr.Resolved
	if action == "" {
		action = tr.Target
	}
	r.Action, r.Egress = parseAction(action)
	return r, nil
}

// New builds an Engine from a config (the historical constructor,
// kept for internal/manage and cmd/quic-proxy). Rules come from
// cfg.Rules; actions are canonicalised at parse time.
func NewEngine(cfg config.Config) *Engine {
	eng, _ := Compile(CompileOptions{Config: cfg})
	return eng
}

// New is NewEngine (historical name).
func New(cfg config.Config) *Engine { return NewEngine(cfg) }

// ChainOptions configures NewChain.
type ChainOptions struct {
	// Table is the resolved rule table (with rule sets loaded); when
	// nil, cfg.Rules are used.
	Table *rules.Table
	// ExitExists validates exit names; nil uses cfg.Egress.
	ExitExists func(string) bool
	// Sets are extra named rule sets (e.g. "cn-domain" /
	// "geoip:cn"); without them a proxy FINAL falls back to DIRECT
	// under the domestic-rules safety valve.
	Sets map[string]*ruleset.Set
}

// NewChain builds the full decision chain: a resolved rule table,
// app overrides, and the default egress.
func NewChain(cfg config.Config, opts ChainOptions) *Engine {
	exitExists := opts.ExitExists
	if exitExists == nil {
		exitExists = func(name string) bool {
			for _, e := range cfg.Egress {
				if e.Name == name {
					return true
				}
			}
			return false
		}
	}
	// A legacy "smart" FINAL is the removed mode's default DIRECT.
	if cfg.Final == egress.Smart {
		cfg.Final = "DIRECT"
	}
	eng, _ := Compile(CompileOptions{
		Config: cfg, Table: opts.Table,
		ExitExists: exitExists, Sets: opts.Sets,
	})
	return eng
}

// Default returns the configured fallback action.
func (e *Engine) Default() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.configuredFinal.Action
}
