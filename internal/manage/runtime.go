package manage

import (
	"fmt"
	"os"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
)

// Runtime registry + hot-reload model (P5, 5gpn-next §1.2 / §1.11).
//
// The live decision state is two pieces with different replacement
// rules, and they must never be confused:
//
//   - policy.Engine: an immutable compiled value, swapped wholesale
//     through atomic.Pointer[policy.Engine] (Manager.engine). A
//     decision in flight keeps its old engine; the next decision
//     sees the new one. Nothing ever copies an Engine, and nothing
//     mutates one in place.
//   - egress.Registry: a single long-lived, mutex-guarded map of
//     dialers. It is never copied (it contains a sync.RWMutex) and
//     never wholesale-replaced; dialers are added / replaced /
//     removed in place through Register / Replace / Remove. That is
//     the registry side of the same guarantee: a dial in flight
//     keeps its dialer object, the next dial resolves the current
//     one.
//
// DoT, sniff and quicfwd all decide through closures that re-read
// the current engine on every connection (Manager.Engine,
// dns.EngineFunc), so a reload reaches them without a restart.

// SetRegistry installs the live egress dialer registry (wired by
// install.Runtime, which owns the same instance the gateway dials
// through). A nil registry is ignored.
func (m *Manager) SetRegistry(r *egress.Registry) {
	if r == nil {
		return
	}
	m.registry.Store(r)
}

// Registry returns the live registry, or a DIRECT-only registry
// when none was wired (a ctl process, tests). The fallback is
// stored, so repeated calls return the same instance.
func (m *Manager) Registry() *egress.Registry {
	if r := m.registry.Load(); r != nil {
		return r
	}
	r := egress.NewRegistry()
	_ = r.Register(egress.Direct, egress.NewDirectDialer())
	m.registry.Store(r)
	return r
}

// SetRuntimeReloader installs the registry re-sync hook run after
// every config reload (installed by install.Runtime: it re-syncs
// the registry dialers from the running bridges, so a reload that
// renamed or removed an exit cannot leave the registry dialing a
// deleted bridge). A nil hook clears it.
func (m *Manager) SetRuntimeReloader(fn func() error) {
	if fn == nil {
		m.SetRuntimePreferenceReloader(nil)
		return
	}
	m.SetRuntimePreferenceReloader(func(bool) error { return fn() })
}

// SetRuntimePreferenceReloader passes the effective preference under
// Manager.mu. The hook must not call Snapshot or otherwise take that lock.
func (m *Manager) SetRuntimePreferenceReloader(fn func(preferIPv4 bool) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.runtimeReloader = fn
}

// SetBridgeAddrResolver installs the resolver from a named exit to
// its running SOCKS5 bridge address (installed by install.Runtime
// / 5gpn-ctl). Nil clears it; with no resolver, switch/test
// verification that needs a bridge is skipped.
func (m *Manager) SetBridgeAddrResolver(fn func(name string) (string, bool)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bridgeAddr = fn
}

// SetProbeRemote overrides the DIRECT TestEgress target (test seam;
// "" restores the default).
func (m *Manager) SetProbeRemote(remote string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.probeRemote = remote
}

// ReloadRuntime rebuilds the live runtime state (engine + registry
// dialers) from disk without touching the config file. It is the
// Manager-side half of a hot reload for callers that already saved
// the config (ruleset background refresh, P7): the whole rebuild
// runs under the same write lock as a save, so a reload can never
// publish an engine built from half-old state. On failure the
// previous engine pointer is restored and the error reported.
func (m *Manager) ReloadRuntime() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reloadLocked()
}

func (m *Manager) syncRuntimeLocked() error {
	if m.runtimeReloader == nil {
		return nil
	}
	return m.runtimeReloader(m.cfg.IPv4Preferred())
}

// saveAndReloadLocked persists the already-mutated config and
// rebuilds the live engine + registry dialers, rolling back to prev
// (in-memory config + disk bytes + engine) when any step fails.
// Callers must hold Manager.mu (write).
//
// The rollback matters because the config file is the durable
// truth: a half-applied save (new bytes on disk, old engine in
// memory, or vice versa) would make the next restart decide
// differently from the running process. 5gpn-next's
// saveAndReloadLocked has the same shape (its sandbox-safe write
// is replaced here by the plain atomic Save — our config lives on
// a writable path).
func (m *Manager) saveAndReloadLocked(prev config.Config) error {
	if m.paths.Config == "" {
		m.engine.Store(nil)
		if err := m.syncRuntimeLocked(); err != nil {
			m.cfg = prev
			return fmt.Errorf("apply config failed, rolled back: %w", err)
		}
		return nil
	}
	prevBytes, prevErr := os.ReadFile(m.paths.Config)
	if err := m.cfg.Save(m.paths.Config); err != nil {
		m.cfg = prev
		m.engine.Store(m.buildEngineLocked())
		return fmt.Errorf("save config: %w", err)
	}
	m.engine.Store(m.buildEngineLocked())
	if err := m.syncRuntimeLocked(); err != nil {
		m.cfg = prev
		if prevErr != nil {
			// M18: the config file did not exist before
			// the save, so "restore the old bytes" means
			// remove the file the save just created —
			// leaving it would keep the new config on
			// disk while memory rolled back to prev.
			if rerr := os.Remove(m.paths.Config); rerr != nil && !os.IsNotExist(rerr) {
				m.engine.Store(m.buildEngineLocked())
				return fmt.Errorf("apply config failed (%v); rollback (removing new config) also failed (%v)", err, rerr)
			}
		} else if werr := writeFileAtomic(m.paths.Config, prevBytes, 0o600); werr != nil {
			m.engine.Store(m.buildEngineLocked())
			return fmt.Errorf("apply config failed (%v); rollback write also failed (%v)", err, werr)
		}
		m.engine.Store(m.buildEngineLocked())
		return fmt.Errorf("apply config failed, rolled back: %w", err)
	}
	return nil
}
