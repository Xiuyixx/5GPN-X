// Package policy implements ordered first-match routing decisions.
//
// Decision chain (5gpn-next applyRules order): BuiltinPre (private
// networks never leave the gateway) -> BuiltinDoHBlock (encrypted-DNS
// endpoints that would bypass the system DNS) -> custom rules ->
// app rules -> GoogleFix -> BuiltinPost (domestic direct fallback)
// -> FINAL (the default exit). A rule's action names its target
// directly — direct / block / proxy / proxy:<Exit> — there is no
// policy map: the old category indirection (a rule naming a
// category, resolved through policy-map.conf at load time) is gone,
// and actions are canonicalised at write time instead
// (internal/rules NormalizeLine).
package policy

import "strings"

type Action string

const (
	ActionDirect Action = "DIRECT"
	ActionBlock  Action = "REJECT"
	// ActionProxy is the parse token for "proxy" / "proxy:<exit>" rule
	// actions (5gpn-next model). A proxy decision whose egress is a
	// named exit carries the exit name as its Action (Egress
	// mirrors it); a proxy decision whose egress is DIRECT carries
	// Action "proxy" with Egress "DIRECT" (P1) — it must stay
	// distinguishable from a direct decision in DoT, where proxy
	// synthesises the gateway IP and direct answers the real IP.
	// Existing dialers key on Decision.Action for named exits and
	// on EgressName() for the bare-proxy case.
	ActionProxy Action = "proxy"
)

// Decision is one routing decision.
//
// Action keeps the historical contract: "DIRECT", "REJECT", "proxy"
// (a bare proxy whose egress is DIRECT), or an exit name (proxy
// target). Egress mirrors the exit name for proxy decisions and is
// "DIRECT" for a bare proxy via the direct egress, "" for
// direct/block. Index is the hit rule's position in the compiled
// rule list: >= 0 for an explicit rule hit, -1 for falling through
// to FINAL (the default exit). There is no mode short-circuit
// anymore: the single engine always runs the full chain (custom
// rules -> app overrides -> domestic direct fallback ->
// FINAL/default exit), so a decision's Index is only ever >= 0 or
// -1. DoT's realIPForClient only returns a real IP for explicit
// direct hits (Index >= 0); a FINAL direct (Index == -1) must be
// synthesised to the gateway IP.
type Decision struct {
	Action string
	Egress string
	Rule   string
	Index  int
	// Err is set when a rule matched but its target could not be
	// resolved (unknown exit), instead of silently falling
	// through to the default.
	Err error
}

// IsDirect reports a direct (gateway-local) decision.
func (d Decision) IsDirect() bool { return d.Action == string(ActionDirect) }

// IsBlock reports a reject/block decision.
func (d Decision) IsBlock() bool {
	return d.Action == string(ActionBlock) || d.Action == "block"
}

// IsProxy reports a proxy decision: a bare "proxy" action, or an
// exit name.
func (d Decision) IsProxy() bool {
	return d.Action == string(ActionProxy) || (d.Action != "" && !d.IsDirect() && !d.IsBlock())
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

// CanonicalActionName returns the canonical rule-action spelling
// for a decision: direct / block / proxy / proxy:<Exit>.
func (d Decision) CanonicalActionName() string {
	switch {
	case d.IsDirect():
		return "direct"
	case d.IsBlock():
		return "block"
	case d.IsProxy():
		if eg := d.EgressName(); eg != "" {
			return "proxy:" + eg
		}
		return "proxy"
	default:
		return strings.TrimSpace(d.Action)
	}
}
