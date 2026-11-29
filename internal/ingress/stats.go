package ingress

import (
	"sync/atomic"
)

// Stats counts gateway events for 5gpn-ctl / probe diagnostics. All
// counters are atomic; Snapshot returns a consistent-ish copy.
type Stats struct {
	Accepted         atomic.Int64 // connections accepted
	ClientDenied     atomic.Int64 // rejected by the ClientCIDR check
	OverLimit        atomic.Int64 // rejected: concurrency limit hit
	SniffOK          atomic.Int64 // host recovered by SNI/Host sniffing
	NoHost           atomic.Int64 // sniff + hint both failed, dropped
	HintHit          atomic.Int64 // hint fallback supplied the host
	HintMiss         atomic.Int64 // hint fallback had nothing
	SelfBlocked      atomic.Int64 // target was the gateway itself
	PolicyDenied     atomic.Int64 // policy REJECT / unresolvable target
	PolicyFallback   atomic.Int64 // retained for compatibility; N2 made empty/unknown egress fail-closed (counted in PolicyDenied), so this stays 0
	BadTargetHit     atomic.Int64 // retained for compatibility; D12 removed the gateway-level bad-target precheck (the SOCKS5 dialer's own bad cache owns that now), so this stays 0
	DialErrors       atomic.Int64 // outbound dial failed
	DialOK           atomic.Int64 // outbound dial succeeded (D20)
	DialMsTotal      atomic.Int64 // sum of successful dial durations, ms (D20: mean = DialMsTotal/DialOK)
	FirstByteTimeout atomic.Int64 // retained for compatibility; D11 removed the gateway-level first-byte watchdog (the SOCKS5 dialer owns it now), so this stays 0
	AcceptErrors     atomic.Int64 // transient accept errors retried (EMFILE et al.)
	ACME             atomic.Int64 // ACME http-01 challenges answered
	Relayed          atomic.Int64 // connections that reached relaying
}

// Snapshot is a point-in-time copy of Stats.
type Snapshot struct {
	Accepted         int64
	ClientDenied     int64
	OverLimit        int64
	SniffOK          int64
	NoHost           int64
	HintHit          int64
	HintMiss         int64
	SelfBlocked      int64
	PolicyDenied     int64
	PolicyFallback   int64
	BadTargetHit     int64
	DialErrors       int64
	DialOK           int64
	DialMsTotal      int64
	FirstByteTimeout int64
	AcceptErrors     int64
	ACME             int64
	Relayed          int64
}

// Snapshot returns the current counter values.
func (s *Stats) Snapshot() Snapshot {
	return Snapshot{
		Accepted:         s.Accepted.Load(),
		ClientDenied:     s.ClientDenied.Load(),
		OverLimit:        s.OverLimit.Load(),
		SniffOK:          s.SniffOK.Load(),
		NoHost:           s.NoHost.Load(),
		HintHit:          s.HintHit.Load(),
		HintMiss:         s.HintMiss.Load(),
		SelfBlocked:      s.SelfBlocked.Load(),
		PolicyDenied:     s.PolicyDenied.Load(),
		PolicyFallback:   s.PolicyFallback.Load(),
		BadTargetHit:     s.BadTargetHit.Load(),
		DialErrors:       s.DialErrors.Load(),
		DialOK:           s.DialOK.Load(),
		DialMsTotal:      s.DialMsTotal.Load(),
		FirstByteTimeout: s.FirstByteTimeout.Load(),
		AcceptErrors:     s.AcceptErrors.Load(),
		ACME:             s.ACME.Load(),
		Relayed:          s.Relayed.Load(),
	}
}
