package monitor

import (
	"encoding/json"
	"os"
	"time"
)

// persisted is the on-disk snapshot format. Only raw samples are
// stored; aggregation is recomputed on read. Kinds are stored too:
// without them a restored exit would lose its Bridge/Node/EndToEnd
// label until the next probe round.
type persisted struct {
	SavedAt time.Time               `json:"saved_at"`
	Probes  map[string][]Sample     `json:"probes"`
	Fw      map[string][]Sample     `json:"fw"`
	DNS     []Sample                `json:"dns"`
	Traffic map[string]*egressBytes `json:"traffic,omitempty"`
	Kinds   map[string]ProbeKind    `json:"kinds,omitempty"`
}

// Save atomically writes the snapshot; a no-op when PersistPath is
// empty.
func (m *Monitor) Save() error {
	if m.PersistPath == "" {
		return nil
	}
	m.mu.Lock()
	p := persisted{
		SavedAt: m.now(),
		Probes:  make(map[string][]Sample, len(m.probes)),
		Fw:      make(map[string][]Sample, len(m.fw)),
		DNS:     m.dns.all(),
		Traffic: make(map[string]*egressBytes, len(m.traffic)),
		Kinds:   make(map[string]ProbeKind, len(m.kinds)),
	}
	for n, k := range m.kinds {
		p.Kinds[n] = k
	}
	for n, r := range m.probes {
		p.Probes[n] = r.all()
	}
	for n, r := range m.fw {
		p.Fw[n] = r.all()
	}
	for n, t := range m.traffic {
		cp := *t
		p.Traffic[n] = &cp
	}
	m.mu.Unlock()

	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	tmp := m.PersistPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, m.PersistPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Load restores from a snapshot; a missing / corrupt file is
// silently ignored (monitoring data may be lost, but it must never
// block startup). Samples older than 25h are dropped, so stale
// data cannot pollute the 24h window.
func (m *Monitor) Load() {
	if m.PersistPath == "" {
		return
	}
	b, err := os.ReadFile(m.PersistPath)
	if err != nil {
		return
	}
	var p persisted
	if err := json.Unmarshal(b, &p); err != nil {
		return
	}
	cutoff := m.now().Add(-25 * time.Hour)
	m.mu.Lock()
	defer m.mu.Unlock()
	for n, ss := range p.Probes {
		r := newRing(probeCap)
		for _, s := range ss {
			if s.At.After(cutoff) {
				r.add(s)
			}
		}
		m.probes[n] = r
	}
	for n, ss := range p.Fw {
		r := newRing(fwCap)
		for _, s := range ss {
			if s.At.After(cutoff) {
				r.add(s)
			}
		}
		m.fw[n] = r
	}
	for _, s := range p.DNS {
		if s.At.After(cutoff) {
			m.dns.add(s)
		}
	}
	for n, t := range p.Traffic {
		if t != nil {
			cp := *t
			m.traffic[n] = &cp
		}
	}
	for n, k := range p.Kinds {
		m.kinds[n] = k
	}
}

// LoadSnapshotFile reads a persisted snapshot into a Health value
// without a live Monitor. It is how the Bot (a separate process)
// renders the health page from the file the gateway persists every
// 10 minutes. A missing / corrupt file is an error the caller
// turns into "no health data yet".
func LoadSnapshotFile(path string) (Health, error) {
	m := New()
	m.PersistPath = path
	m.Load()
	if len(m.probes) == 0 && len(m.fw) == 0 && len(m.traffic) == 0 {
		// Distinguish "no file" from "an empty snapshot": the
		// caller wants to know whether any data exists at all.
		if _, err := os.Stat(path); err != nil {
			return Health{}, err
		}
	}
	return m.Snapshot(), nil
}
