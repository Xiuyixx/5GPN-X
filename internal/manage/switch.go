package manage

import (
	"context"
	"fmt"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// SwitchEgress sets the default exit to name, with the 5gpn-next
// safety gates (manage.SwitchEgress). It is the single gated
// switch entry: 5gpn-ctl --set-exit (via SwitchEgressFull, which
// also returns the preflight warnings), the Bot, and `5gpn-go
// set-exit` (via Manager.SetDefault) all funnel through here, so
// no switch path can bypass either gate.
//
//  1. A proxy exit only carries the "foreign fallback". Before
//     switching to one, the domestic direct rule sets
//     (cn-domain + geoip:cn) must be ready — refreshed on demand —
//     or the switch is refused, so a rules-source outage can never
//     degrade "foreign exit" into "global proxy for domestic
//     traffic too".
//  2. Before the switch lands, the exit's bridge must pass an
//     end-to-end verification (a real GET /generate_204 through
//     its SOCKS5 address, 8s): switching to a dead exit would
//     take all foreign traffic offline at once. This gate runs
//     when a bridge address is known in this process; the
//     engine-wired path verifies again inside ApplyCurrentExit.
//
// "local" (DIRECT) skips both gates: it routes no foreign traffic
// through a proxy exit. There is no "smart" anymore: the single
// engine always runs, so SwitchEgress only ever changes the
// default exit, never the routing model.
//
// NOTE: the gates live here, not in ApplyCurrentExit: that method
// is also the rollback / direct-store switch used by tests and by
// the exit lifecycle, and it must complete even when the domestic
// sets are not loaded (see TestDefaultExitSwitchWithRulesStoreNoDeadlock).
func (m *Manager) SwitchEgress(ctx context.Context, name string) error {
	_, _, err := m.SwitchEgressFull(ctx, name)
	return err
}

// SwitchEgressFull is SwitchEgress reporting whether the exit
// changed and the preflight warnings (the 5gpn-ctl --set-exit
// output contract). Callers that only need the switch use
// SwitchEgress.
func (m *Manager) SwitchEgressFull(ctx context.Context, name string) (bool, []string, error) {
	switch name {
	case "", egress.Local, egress.Direct, "direct":
		return m.ApplyCurrentExit(ctx, egress.Local)
	}
	if !m.ExitStore().Exists(name) {
		return false, nil, fmt.Errorf("unknown exit %q", name)
	}
	// Gate 1: domestic rules ready (refresh on demand).
	if err := m.ensureDomesticRules(ctx); err != nil {
		return false, nil, fmt.Errorf("domestic direct rules not ready, refusing switch (current exit unchanged): %w", err)
	}
	// Gate 2: end-to-end verification of the bridge BEFORE the
	// switch (5gpn-next SwitchEgress: verify 8s, refuse on
	// failure). With an engine, ApplyCurrentExit verifies again
	// after bringing the bridge up, but the check here is the one
	// that keeps a dead node out of current-exit: an engine-wired
	// Apply would verify too late (the bridge is already up) and
	// its failure is ignored by SetExit callers. The running
	// bridge is tried first; when this process has no running
	// bridge for the exit (a Bot process, which owns no bridges),
	// the switchVerifier -- a temporary bridge (fix10
	// AddBridgeVerifier) -- proves it instead. Skipping
	// verification is no longer an option when a verifier is
	// wired: that hole is how HKBN-WTT became default while
	// link=down (fix11). When neither is available (a ctl
	// without a data plane), the engine-wired Apply is the last
	// line of defence.
	//
	// The hooks are snapshotted under RLock (M22) so a
	// concurrent Set* call cannot race the reads below.
	bridgeAddr := m.bridgeAddrResolver()
	switchVerifier := m.switchVerifierFn()
	verify := func() error {
		verified := false
		if bridgeAddr != nil {
			if addr, ok := bridgeAddr(name); ok && addr != "" {
				if err := egress.VerifyEgress(addr, 8*time.Second); err != nil {
					return fmt.Errorf("exit %q verification failed, not switching: %w", name, err)
				}
				verified = true
			}
		}
		if !verified && switchVerifier != nil {
			exit, err := m.ExitStore().LoadExit(name)
			if err != nil {
				return fmt.Errorf("exit %q cannot be read: %w", name, err)
			}
			vctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			if err := switchVerifier(vctx, exit); err != nil {
				return fmt.Errorf("exit %q verification failed, not switching: %w", name, err)
			}
		}
		return nil
	}
	if err := verify(); err != nil {
		return false, nil, err
	}
	// M20: re-check immediately before the switch lands. Gate 1
	// and Gate 2 ran before this point, and the exit (or its
	// bridge) may have vanished in between — the existence
	// check runs under Manager.mu, and the bridge is verified
	// again, so a switch cannot land on an exit that is gone or
	// dead by the time current-exit is written. (The store
	// re-checks existence itself inside ApplyCurrentExit, under
	// its own lock, as the last word before writing.)
	m.mu.Lock()
	exists := m.ExitStore().Exists(name)
	m.mu.Unlock()
	if !exists {
		return false, nil, fmt.Errorf("unknown exit %q", name)
	}
	if err := verify(); err != nil {
		return false, nil, err
	}
	return m.ApplyCurrentExit(ctx, name)
}

// ensureDomesticRules makes sure cn-domain and geoip:cn are loaded
// and non-empty. The live engine is checked first; otherwise the
// sets are loaded from the cache, and if that is not Ready, one
// network refresh is attempted (60s budget) and the engine is
// re-armed. Any failure is fail-closed: the caller must refuse the
// switch.
func (m *Manager) ensureDomesticRules(ctx context.Context) error {
	if m.Engine().DomesticRulesReady() {
		return nil
	}
	f := ruleset.NewFetcher(ruleset.CacheDir(""))
	sets := m.builtinSetSources()
	loaded := ruleset.LoadBuiltinSetsCachedFrom(f, sets)
	if !loaded.Ready() {
		rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		loaded = ruleset.LoadBuiltinSetsFrom(rctx, f, sets)
	}
	if loaded.Ready() {
		m.SetBuiltinSets(loaded.Sets)
		if m.Engine().DomesticRulesReady() {
			return nil
		}
	}
	return fmt.Errorf("cn-domain / geoip:cn not ready (cn-domain: %d domains, geoip:cn: %d prefixes)",
		loaded.CNDomainCount(), loaded.GeoIPCNCount())
}

// SetBuiltinSetSources overrides the builtin rule-set download
// sources (default: the configured rulesets, else the Loyalsoldier
// defaults). It is the seam ensureDomesticRules and the refresher
// tests use to point at a local server; production never calls it.
func (m *Manager) SetBuiltinSetSources(sets []ruleset.BuiltinSet) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.builtinSources = sets
}

// builtinSetSources returns the builtin set sources: the override
// when set, the configured rulesets when they name cn-domain /
// geoip:cn, else the Loyalsoldier defaults. Only the two domestic
// sets matter here; any other configured ruleset is irrelevant to
// the safety valve.
func (m *Manager) builtinSetSources() []ruleset.BuiltinSet {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.builtinSources) > 0 {
		return m.builtinSources
	}
	var out []ruleset.BuiltinSet
	for _, rs := range m.cfg.RuleSets {
		switch rs.Name {
		case ruleset.BuiltinCNDomainName, ruleset.BuiltinGeoIPCNName:
			out = append(out, ruleset.BuiltinSet{
				Name: rs.Name, URL: rs.URL, Behavior: rs.Behavior,
				IntervalHours: ruleset.BuiltinRefreshIntervalHours,
			})
		}
	}
	if len(out) == 0 {
		return ruleset.DefaultBuiltinSets()
	}
	return out
}
