package main

import (
	"context"
	"fmt"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/dataplane/process"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/manage"
	"github.com/Xiuyixx/5GPN-X/internal/ruleset"
)

// cmdProbe runs the P5 layered diagnosis for one target
// (ingress → policy → egress → connect → app) and prints the
// trace. Exit 0 only when every layer passes; a failed trace is
// printed first, then reported as an error (exit 1), so the
// operator sees which layer failed instead of a bare error line.
func (c *CLI) cmdProbe(ctx context.Context, target string) error {
	m, err := c.manager()
	if err != nil {
		return err
	}
	// N2-4: the probe must decide with the same rules the
	// gateway uses. A freshly opened manager carries no compiled
	// rule table (Open loads only the config + mode), so without
	// this refresh every probe decides from the default FINAL
	// and a user rule (e.g. a block) never shows up at layer 2.
	// A compile failure is reported instead of probing with a
	// stale or default table.
	if err := m.RefreshRules(); err != nil {
		return err
	}
	c.refreshProbeBuiltinSets(m)
	if err := c.wireProbeRegistry(ctx, m); err != nil {
		return err
	}
	tr := m.Probe(ctx, target)
	fmt.Fprint(c.out(), tr.String()+"\n")
	if !tr.OK() {
		return fmt.Errorf("probe failed")
	}
	return nil
}

// refreshProbeBuiltinSets loads the domestic rule sets from the
// cache (no network) so smart-mode probe decisions see the same
// cn-domain / geoip:cn tables as the gateway. Best effort: with
// no cache the probe still reflects the user's rules.conf.
func (c *CLI) refreshProbeBuiltinSets(m *manage.Manager) {
	f := ruleset.NewFetcher(ruleset.CacheDir(""))
	if load := ruleset.LoadBuiltinSetsCachedFrom(f, ruleset.DefaultBuiltinSetsFor(m.Snapshot().Apps)); load.Ready() {
		m.SetBuiltinSets(load.Sets)
	}
}

// bridgeAdopter is the adopt-only subset of the dataplane manager
// (process.Manager.Adopt): resolve a live on-disk bridge without
// starting one. The CLI talks to the dataplane through the
// DataplaneManager interface, which has no Adopt method, so the
// probe asserts it — a fake dataplane without Adopt simply keeps
// the old Get-only behaviour.
type bridgeAdopter interface {
	Adopt(ctx context.Context, name string, mapped outbounds.Mapped) (*process.Instance, bool, error)
}

// wireProbeRegistry builds the egress registry the probe resolves
// exits against: DIRECT plus one SOCKS5 dialer per exit whose
// dataplane bridge has a SOCKS5 address. With no dataplane wired
// (a bare manager) only DIRECT is present, so a named-exit
// decision reports the exit missing explicitly instead of silently
// falling back to DIRECT. The bridge resolver is installed too,
// so the probe's switch-time verification path can find bridges.
//
// N2-4: a fresh ctl process has an empty dataplane manager —
// bridges started by the gateway or an earlier ctl live on disk,
// not in this process's memory, so Get used to miss every exit
// and layer 3 always reported "exit missing". The registry is now
// built after adopting the on-disk bridges (read-only: Adopt never
// starts a process), so a healthy bridge resolves and a dead one
// honestly reports missing.
func (c *CLI) wireProbeRegistry(ctx context.Context, m *manage.Manager) error {
	reg := egress.NewRegistry()
	if err := reg.Register(egress.Direct, egress.NewDirectDialer()); err != nil {
		return err
	}
	if c.Dataplane != nil {
		// Adopt diagnostics go to stderr (the trace itself is
		// stdout), so a replaced bridge is visible without
		// polluting the trace.
		if pm, ok := c.Dataplane.(*process.Manager); ok {
			pm.WithLogf(func(format string, args ...any) {
				fmt.Fprintf(c.errOut(), format+"\n", args...)
			})
		}
		names, err := m.ExitStore().Names()
		if err != nil {
			return err
		}
		if adopter, ok := c.Dataplane.(bridgeAdopter); ok {
			for _, name := range names {
				if name == egress.Local {
					continue
				}
				if _, ok := c.Dataplane.Get(name); ok {
					continue
				}
				exit, err := m.ExitStore().LoadExit(name)
				if err != nil {
					continue
				}
				if exit.Type == egress.TypeDirect || exit.Type == egress.TypeRouter {
					continue
				}
				mapped, err := outbounds.FromExit(name, exit)
				if err != nil {
					continue
				}
				// Adopt-only: a dead or mismatched bridge is
				// simply not adopted, and layer 3 reports it
				// missing — the probe never starts a bridge.
				_, _, _ = adopter.Adopt(ctx, name, mapped)
			}
		}
		for _, name := range names {
			inst, ok := c.Dataplane.Get(name)
			if !ok || inst == nil {
				continue
			}
			if addr := inst.SocksAddr(); addr != "" {
				if err := reg.Replace(name, egress.NewSOCKS5Dialer(addr)); err != nil {
					return err
				}
			}
		}
		m.SetBridgeAddrResolver(func(name string) (string, bool) {
			inst, ok := c.Dataplane.Get(name)
			if !ok || inst == nil {
				return "", false
			}
			addr := inst.SocksAddr()
			if addr == "" {
				return "", false
			}
			return addr, true
		})
	}
	m.SetRegistry(reg)
	return nil
}
