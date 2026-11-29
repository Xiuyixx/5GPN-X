package dns

import (
	"context"
	"net/netip"
)

// Decision is the subset of a policy decision the DNS pipeline
// needs: the resolved action ("DIRECT", "REJECT", "proxy", or an
// exit name), the hit rule's index, and the rule text.
//
// Index distinguishes an explicit hit (>= 0) from falling through
// to FINAL (-1). See RealIP.
//
// Egress is the exit a proxy decision routes through ("DIRECT" for
// a bare proxy whose default exit is direct, else the exit name);
// "" for direct/block decisions. DoT needs it because a proxy
// decision with Egress "DIRECT" is still a proxy decision — it
// must be synthesised to the gateway IP, never answered with the
// real IP — while the gateway dials it out directly.
type Decision struct {
	Action string
	Egress string
	Index  int
	Rule   string
	Err    error
}

// IsBlock reports a reject/block decision.
func (d Decision) IsBlock() bool { return d.Action == "REJECT" || d.Action == "block" }

// IsDirect reports a direct (gateway-local) decision.
func (d Decision) IsDirect() bool { return d.Action == "DIRECT" }

// IsProxy reports a proxy decision: a bare "proxy" action or an
// exit name.
func (d Decision) IsProxy() bool {
	return d.Action == "proxy" || (d.Action != "" && !d.IsDirect() && !d.IsBlock())
}

// EgressName returns the exit a proxy decision routes to ("" otherwise).
func (d Decision) EgressName() string {
	if d.Egress != "" {
		return d.Egress
	}
	if d.IsProxy() {
		return d.Action
	}
	return ""
}

// RealIP reports whether DoT may answer this direct decision with
// the real upstream IP: only an explicit direct hit (Index >= 0,
// 5gpn-next realIPForClient). A FINAL direct (Index == -1) must be
// synthesised to the gateway IP, because its meaning is "unmatched
// traffic leaves via the gateway's public IP" — handing the phone
// the real IP would make it connect directly from the cellular
// network and fail. A proxy decision (Action "proxy", or any exit
// name) is never a real-IP decision, even when its egress is
// DIRECT: the phone must go through the gateway.
func (d Decision) RealIP() bool {
	return d.IsDirect() && d.Err == nil && d.Index >= 0
}

// Decider is the policy-engine interface the DNS pipeline decides
// through. It is implemented by *policy.Engine (see its Decide,
// ShortCircuit and DecideResolved methods); the interface lives
// here because this package cannot import internal/policy
// (policy -> rules -> dns would cycle).
//
// The DoT handler (Pipeline.ServeDNS) needs the three-step flow,
// not just the one-shot Decide: short-circuit first (no upstream
// query for an explicit block/proxy hit), then resolve, then
// decide again with the resolved addresses (GEOIP second net).
type Decider interface {
	// Decide resolves one domain through the engine (short-circuit,
	// then resolve, then decide with the resolved addresses).
	Decide(ctx context.Context, host string, port int) Decision
	// ShortCircuit is the pure-domain short-circuit decision:
	// ok=false means the decision needs resolved addresses.
	ShortCircuit(host string, port int) (Decision, bool)
	// DecideResolved decides with caller-supplied addresses (e.g.
	// DoT's real upstream answer), avoiding a second resolution.
	DecideResolved(host string, port int, addrs []netip.Addr) Decision
}
