// Package runtime connects policy decisions to actual egress dialers.
//
// The full decision chain (rules -> policy map -> app override ->
// default) is plugged in through a Decider; by default the manager's
// decision is used. Dial resolves an IP-literal destination through
// the IP chain (DecisionIP) and a domain through the domain chain.
package runtime

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/policy"
)

// Decider resolves a destination to a routing decision. policy.Engine
// satisfies this interface directly (Match / MatchIP).
type Decider interface {
	Match(appKey, domain string) policy.Decision
	MatchIP(appKey string, ip netip.Addr) policy.Decision
}

// managerDecider adapts manage.Manager to the Decider interface
// (domain decisions and IP-literal decisions alike).
type managerDecider struct{ m *manage.Manager }

func (d managerDecider) Match(appKey, domain string) policy.Decision {
	return d.m.Decision(appKey, domain)
}

func (d managerDecider) MatchIP(appKey string, ip netip.Addr) policy.Decision {
	return d.m.DecisionIP(appKey, ip)
}

type Runtime struct {
	mu      sync.RWMutex
	manager *manage.Manager
	decider Decider
	dialers map[string]egress.Dialer
}

// New builds a Runtime using the manager's decision (the historical
// behaviour).
func New(manager *manage.Manager) *Runtime {
	return &Runtime{manager: manager, decider: managerDecider{manager}, dialers: map[string]egress.Dialer{}}
}

// NewWithDecider builds a Runtime whose decisions come from d (the
// full chain: policy.NewChain with a resolved rule table and policy
// map). The manager is retained for egress/dialer state.
func NewWithDecider(manager *manage.Manager, d Decider) *Runtime {
	r := New(manager)
	r.decider = d
	return r
}

// SetDecider replaces the decision source (e.g. after the rule table
// or policy map is reloaded).
func (r *Runtime) SetDecider(d Decider) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.decider = d
}

func (r *Runtime) Register(name string, dialer egress.Dialer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dialers[name] = dialer
}

// Decide resolves a destination without dialing. When addrHost parses
// as an IP literal the IP chain is used; otherwise the domain chain.
func (r *Runtime) Decide(appKey, domain, addr string) policy.Decision {
	r.mu.RLock()
	d := r.decider
	r.mu.RUnlock()
	host := domain
	if host == "" {
		host, _, _ = net.SplitHostPort(addr)
	}
	if host == "" {
		host = addr
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return d.MatchIP(appKey, ip)
	}
	return d.Match(appKey, host)
}

// Dial dials addr through the decided egress. REJECT/block decisions
// and unresolvable targets are errors; DIRECT uses the DIRECT dialer
// (or the dialer registered under the resolved exit name).
// dialerKey resolves a policy decision to a registered dialer
// name, the same way the gateway's pickDialer does (P1): a proxy
// decision dials through its egress — proxy:DIRECT means the
// direct dialer (the phone still came through the gateway; DoT
// synthesised it there), a named exit means that exit's dialer —
// and a direct decision dials through DIRECT. Resolving by
// Action alone breaks proxy:DIRECT (Action "proxy" has no
// dialer); that is how app -> DIRECT stopped dialling after the
// fix13 decision representation changed.
func dialerKey(d policy.Decision) string {
	if d.IsProxy() {
		return d.EgressName()
	}
	return d.Action
}

func (r *Runtime) Dial(ctx context.Context, appKey, domain, addr string) (net.Conn, error) {
	decision := r.Decide(appKey, domain, addr)
	if decision.Err != nil {
		return nil, fmt.Errorf("routing %s: %w", decision.Rule, decision.Err)
	}
	if decision.Action == "REJECT" || decision.Action == "block" {
		return nil, fmt.Errorf("blocked by %s", decision.Rule)
	}
	target := dialerKey(decision)
	if target == "" {
		return nil, fmt.Errorf("empty routing target")
	}
	r.mu.RLock()
	dialer, ok := r.dialers[target]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("no dialer registered for %s", target)
	}
	return dialer.DialContext(ctx, addr)
}

// DialIP dials an IP-literal destination through the IP chain.
func (r *Runtime) DialIP(ctx context.Context, appKey string, ip netip.Addr, addr string) (net.Conn, error) {
	r.mu.RLock()
	d := r.decider
	r.mu.RUnlock()
	decision := d.MatchIP(appKey, ip)
	if decision.Err != nil {
		return nil, fmt.Errorf("routing %s: %w", decision.Rule, decision.Err)
	}
	if decision.Action == "REJECT" || decision.Action == "block" {
		return nil, fmt.Errorf("blocked by %s", decision.Rule)
	}
	target := dialerKey(decision)
	if target == "" {
		return nil, fmt.Errorf("empty routing target")
	}
	r.mu.RLock()
	dialer, ok := r.dialers[target]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("no dialer registered for %s", target)
	}
	return dialer.DialContext(ctx, addr)
}
