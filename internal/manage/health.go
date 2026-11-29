package manage

import (
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/config"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/monitor"
)

// Health reporting (P5, 5gpn-next manage.HealthReport /
// MonitorSettings / TrafficSummary). The monitor lives in the
// gateway process (install.Runtime wires it); a ctl process or a
// test manager has none, and every method below reports that
// instead of inventing health data.

// SetMonitor attaches the health monitor (wired by
// install.Runtime). The monitor inherits the alert settings
// already persisted in the config (P7): a Bot edit made while the
// gateway was down, or by the Bot process (which has no monitor of
// its own), must not be lost when the monitor is attached.
func (m *Manager) SetMonitor(mon *monitor.Monitor) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.monitor = mon
	if mon != nil {
		applyMonitorConfig(mon, m.cfg.Monitor)
	}
}

// applyMonitorConfig applies persisted alert settings to a
// monitor. Zero AlertAfter / CooldownMin leave that item at its
// default (Monitor.SetAlertPolicy ignores zero values); the
// Disabled flag is applied unconditionally.
func applyMonitorConfig(mon *monitor.Monitor, cfg config.MonitorConfig) {
	mon.SetAlertPolicy(cfg.AlertAfter, time.Duration(cfg.CooldownMin)*time.Minute)
	mon.Disabled = cfg.AlertsDisabled
}

// reloadMonitorSettingsLocked re-reads the alert settings from the
// config file on disk and applies them to the attached monitor.
// It runs inside Reload (SIGHUP): the Bot process and the gateway
// are separate processes sharing only the file, so this is the
// channel by which a Bot edit reaches the live monitor. It is
// best-effort — a missing or unreadable config keeps the running
// settings, and a reload must never fail the gateway over this.
// It only touches the Monitor section: other config sections have
// their own reload paths and must not be clobbered here.
func (m *Manager) reloadMonitorSettingsLocked() {
	if m.paths.Config == "" || m.monitor == nil {
		return
	}
	cfg, err := config.Load(m.paths.Config)
	if err != nil {
		return
	}
	m.cfg.Monitor = cfg.Monitor
	applyMonitorConfig(m.monitor, cfg.Monitor)
}

// Monitor returns the attached health monitor, or nil.
func (m *Manager) Monitor() *monitor.Monitor {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.monitor
}

// HealthReport returns the monitor's snapshot, filtered to exits
// that still exist (a deleted exit's stale rows must not linger on
// the health page). ok=false when no monitor is wired.
func (m *Manager) HealthReport() (monitor.Health, bool) {
	mon := m.Monitor()
	if mon == nil {
		return monitor.Health{}, false
	}
	h := mon.Snapshot()
	alive := map[string]bool{egress.Direct: true}
	if names, err := m.ExitStore().Names(); err == nil {
		for _, n := range names {
			alive[n] = true
		}
	}
	kept := h.Egress[:0]
	for _, e := range h.Egress {
		if alive[e.Name] {
			kept = append(kept, e)
		}
	}
	h.Egress = kept
	return h, true
}

// HealthAnomalies returns one exit's recent anomalous probe points
// (failed or notably slow), newest first, at most limit. Nil when
// no monitor is wired.
func (m *Manager) HealthAnomalies(name string, limit int) []monitor.Sample {
	mon := m.Monitor()
	if mon == nil {
		return nil
	}
	return mon.Anomalies(name, limit)
}

// MonitorSettings returns the alert threshold (consecutive failed
// probe cycles before an alert), the alert cooldown in minutes, and
// whether alerts are disabled. With a monitor wired it reports the
// live values; without one (the Bot process, a ctl) it reports the
// persisted settings from the config — the values the gateway will
// apply on its next reload — falling back to the defaults only when
// nothing was ever persisted.
func (m *Manager) MonitorSettings() (alertAfter, cooldownMin int, disabled bool) {
	mon := m.Monitor()
	if mon == nil {
		m.mu.RLock()
		cfg := m.cfg.Monitor
		m.mu.RUnlock()
		after := cfg.AlertAfter
		if after <= 0 {
			after = monitor.DefaultAlertAfter
		}
		cooldown := cfg.CooldownMin
		if cooldown <= 0 {
			cooldown = int(monitor.DefaultAlertCooldown / time.Minute)
		}
		return after, cooldown, cfg.AlertsDisabled
	}
	after, cooldown := mon.AlertPolicy()
	return after, int(cooldown / time.Minute), mon.Disabled
}

// SetMonitorAlerts adjusts the alert threshold / cooldown at
// runtime; a nil disabled leaves the disabled flag unchanged, and
// a zero alertAfter / cooldownMin leaves that item unchanged
// (matching Monitor.SetAlertPolicy).
//
// P7: the settings are persisted into the config file, not just
// applied in memory. The Bot process has no monitor wired, and
// its edits are exactly what must survive: they are written here,
// and the gateway applies them on its next SIGHUP reload
// (Reload / reloadMonitorSettingsLocked) — the Bot triggers that
// reload right after writing (bot.LiveOps SetMonitorAlerts), so
// the change takes effect immediately instead of waiting for an
// unrelated reload. With a monitor wired in this process the live
// values change immediately as well.
func (m *Manager) SetMonitorAlerts(alertAfter, cooldownMin int, disabled *bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if mon := m.monitor; mon != nil {
		mon.SetAlertPolicy(alertAfter, time.Duration(cooldownMin)*time.Minute)
		if disabled != nil {
			mon.Disabled = *disabled
		}
	}
	if alertAfter > 0 {
		m.cfg.Monitor.AlertAfter = alertAfter
	}
	if cooldownMin > 0 {
		m.cfg.Monitor.CooldownMin = cooldownMin
	}
	if disabled != nil {
		m.cfg.Monitor.AlertsDisabled = *disabled
	}
	return m.saveLocked()
}

// EgressTraffic is one exit's forwarded byte totals.
type EgressTraffic struct {
	Name      string `json:"name"`
	UpBytes   int64  `json:"up_bytes"`
	DownBytes int64  `json:"down_bytes"`
}

// TrafficSummary aggregates forwarded bytes per exit from the
// monitor's counters. ok=false when no monitor is wired (there is
// no separate traffic store; the monitor is the source of truth).
func (m *Manager) TrafficSummary() (TrafficSummary, bool) {
	h, ok := m.HealthReport()
	if !ok {
		return TrafficSummary{}, false
	}
	var s TrafficSummary
	for _, e := range h.Egress {
		s.Egress = append(s.Egress, EgressTraffic{Name: e.Name, UpBytes: e.UpBytes, DownBytes: e.DownBytes})
		s.TotalUp += e.UpBytes
		s.TotalDown += e.DownBytes
	}
	return s, true
}

// TrafficSummary is the per-exit traffic aggregate.
type TrafficSummary struct {
	Egress    []EgressTraffic `json:"egress"`
	TotalUp   int64           `json:"up_bytes"`
	TotalDown int64           `json:"down_bytes"`
}
