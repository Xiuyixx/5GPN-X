// Package monitor provides the gateway's built-in health monitor:
// exit probes, real-forwarding results, DoT upstream latency, and
// alerts (5gpn-next internal/monitor).
//
// Why it exists: a user's "it lagged a moment ago" is a transient
// event; SSH-ing in later only shows a static snapshot. Monitoring
// must sample continuously inside the gateway so the Bot can look
// back at which exit / DNS / session level was bad.
//
// Design: all data lives in in-memory ring buffers (1500 probes per
// exit ≈ 25h); a 10-minute aggregate snapshot survives restarts on
// disk. A sampling failure never affects forwarding: this package
// only observes, it never decides anything on the data plane.
package monitor

import (
	"context"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"
)

const (
	// ProbeInterval is the exit probe period.
	ProbeInterval = 60 * time.Second
	// probeTimeout matches the data-plane egress.DialTimeout: a
	// probe more tolerant than real traffic is meaningless —
	// user traffic times out at 4s.
	probeTimeout = 4 * time.Second

	probeCap = 1500 // ≈ 25h @ 60s
	fwCap    = 1024 // real forwarding results, kept by count
	dnsCap   = 2048 // DoT upstream query results

	// DefaultAlertAfter is how many consecutive failures trigger
	// an alert. One failure may be a single-point jitter; three
	// cycles (≈3 minutes) is worth bothering a human about.
	DefaultAlertAfter = 3
	// DefaultAlertCooldown is the minimum gap between alerts for
	// the same exit.
	DefaultAlertCooldown = 30 * time.Minute

	// SaveInterval is the aggregate-snapshot persist period.
	// Upgrades/restarts are exactly when history is most wanted;
	// a pure-memory buffer would be wiped by them.
	SaveInterval = 10 * time.Minute

	// DefaultProbeRemote / DefaultProbePath are the end-to-end
	// probe target. cp.cloudflare.com /generate_204 is a
	// connectivity probe: anycast, no content, no load on the
	// peer. CONNECT success is not enough — the bridge answers
	// SOCKS CONNECT optimistically — the HTTP response must be
	// read before the link counts as up.
	DefaultProbeRemote = "cp.cloudflare.com:80"
	DefaultProbePath   = "/generate_204"

	// DefaultPersistPath is where the aggregate snapshot lives.
	// The Bot (a separate process) reads the same file to render
	// the health page.
	DefaultPersistPath = "/var/lib/5gpn/health.json"
)

// HealthFilePath returns the snapshot path, overridable with
// PGW_HEALTH_FILE (tests point it at a temp dir).
func HealthFilePath() string {
	if v := os.Getenv("PGW_HEALTH_FILE"); v != "" {
		return v
	}
	return DefaultPersistPath
}

// ProbeKind says what one probe actually measured.
//
// The distinction matters: "probe xx ms" against the local
// loopback bridge and across an international link are two
// different things. An early version only handshook the local
// SOCKS5 bridge, so every exit showed 0ms and users reasonably
// concluded the monitor was broken — a metric must carry its own
// semantics.
type ProbeKind uint8

const (
	// ProbeKindUnknown is for samples restored from a snapshot:
	// before the first post-restart probe round, what was measured
	// then cannot be determined, so the label stays neutral.
	ProbeKindUnknown ProbeKind = iota
	// ProbeKindBridge only negotiates the SOCKS5 version with the
	// local bridge: it proves the bridge process is alive. The
	// latency is loopback-grade and says nothing about link delay.
	ProbeKindBridge
	// ProbeKindNode connects TCP directly to the node server: the
	// gateway-to-node one-way RTT.
	ProbeKindNode
	// ProbeKindEndToEnd CONNECTs through the exit to a remote
	// target and completes an HTTP round trip: the true
	// end-to-end latency.
	ProbeKindEndToEnd
)

// Label is the short panel label.
func (k ProbeKind) Label() string {
	switch k {
	case ProbeKindBridge:
		return "桥"
	case ProbeKindNode:
		return "节点"
	case ProbeKindEndToEnd:
		return "链路"
	}
	return "探测"
}

// Target is one probeable exit endpoint.
type Target struct {
	Name string
	Addr string // host:port; a SOCKS5 exit fills in its local bridge address
	// Socks5 means the probe speaks SOCKS5, not bare TCP.
	Socks5 bool
	// Remote, when non-empty (requires Socks5), makes the probe
	// CONNECT through the exit to that target and do one HTTP
	// GET; the timing only covers the request round trip — the
	// latency the user actually cares about.
	Remote string
	// Path is the HTTP probe path; empty means DefaultProbePath.
	Path string
	// Kind labels what this probe measures, for honest display.
	Kind ProbeKind
}

// Sample is one sampling result.
//
// Latency is stored in microseconds: a local bridge handshake
// takes tens of microseconds, and millisecond precision would
// truncate it all to 0, making the panel look broken.
type Sample struct {
	At time.Time `json:"At"`
	US int64     `json:"us"`
	OK bool      `json:"OK"`
}

// ring is a fixed-capacity ring buffer. Not concurrency-safe; the
// Monitor's lock protects it.
type ring struct {
	buf  []Sample
	next int
	full bool
}

func newRing(capacity int) *ring { return &ring{buf: make([]Sample, capacity)} }

func (r *ring) add(s Sample) {
	r.buf[r.next] = s
	r.next = (r.next + 1) % len(r.buf)
	if r.next == 0 {
		r.full = true
	}
}

// all returns all samples in time order.
func (r *ring) all() []Sample {
	if !r.full {
		return append([]Sample(nil), r.buf[:r.next]...)
	}
	out := make([]Sample, 0, len(r.buf))
	out = append(out, r.buf[r.next:]...)
	out = append(out, r.buf[:r.next]...)
	return out
}

func (r *ring) since(t time.Time) []Sample {
	var out []Sample
	for _, s := range r.all() {
		if !s.At.Before(t) {
			out = append(out, s)
		}
	}
	return out
}

// Window is an aggregation over a time window. Latencies are
// microseconds throughout.
type Window struct {
	Count      int
	Fail       int
	AvgUS      int64
	P95US      int64
	MaxUS      int64
	LastFailAt time.Time
}

// Avg / P95 / Max return human-readable latencies.
func (w Window) Avg() string { return FormatUS(w.AvgUS) }
func (w Window) P95() string { return FormatUS(w.P95US) }
func (w Window) Max() string { return FormatUS(w.MaxUS) }

// FormatUS formats microseconds with a unit.
//
// Sub-millisecond values keep one decimal and converge tiny values:
// "0ms" reads as broken, "0.043ms" is meaningless precision.
//
// "≤" instead of "<": the value is pasted straight into a Bot HTML
// message, and a bare "<" is parsed by Telegram as a tag start and
// the whole page fails with 400.
func FormatUS(us int64) string {
	switch {
	case us <= 0:
		return "0ms"
	case us < 100:
		return "≤0.1ms"
	case us < 10_000:
		return fmt.Sprintf("%.1fms", float64(us)/1000)
	default:
		return fmt.Sprintf("%dms", (us+500)/1000)
	}
}

// FailRate returns the failure rate (0~1).
func (w Window) FailRate() float64 {
	if w.Count == 0 {
		return 0
	}
	return float64(w.Fail) / float64(w.Count)
}

func summarize(ss []Sample) Window {
	var w Window
	var sum int64
	var lat []int64
	for _, s := range ss {
		w.Count++
		if !s.OK {
			w.Fail++
			if s.At.After(w.LastFailAt) {
				w.LastFailAt = s.At
			}
			continue
		}
		sum += s.US
		lat = append(lat, s.US)
		if s.US > w.MaxUS {
			w.MaxUS = s.US
		}
	}
	if len(lat) > 0 {
		w.AvgUS = sum / int64(len(lat))
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		idx := len(lat) * 95 / 100
		if idx >= len(lat) {
			idx = len(lat) - 1
		}
		w.P95US = lat[idx]
	}
	return w
}

// egressBytes is one exit's cumulative traffic.
type egressBytes struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

// Monitor is the health-monitoring hub.
type Monitor struct {
	mu        sync.Mutex
	probes    map[string]*ring
	fw        map[string]*ring
	dns       *ring
	consec    map[string]int
	alerted   map[string]bool
	lastAlert map[string]time.Time
	traffic   map[string]*egressBytes
	kinds     map[string]ProbeKind

	// AlertAfter / AlertCooldown may be overridden by config;
	// zero values use the defaults.
	AlertAfter    int
	AlertCooldown time.Duration
	// Disabled suppresses alerts (sampling still runs, so the
	// health page keeps showing data).
	Disabled bool

	// PersistPath enables snapshot persistence and restore when
	// non-empty.
	PersistPath string

	// ProbeTarget is the end-to-end probe remote, shown on the
	// panel only.
	ProbeTarget string

	// Targets returns the currently probeable exits; it follows
	// config hot reloads automatically.
	Targets func() []Target
	// Notify sends an alert (may be nil: silent when the Bot is
	// not enabled).
	Notify func(text string)
	// SniffActive / QUICActive return (active, max); may be nil.
	SniffActive func() (int, int)
	QUICActive  func() (int, int)

	// Guard validates a probe target before dialing (may be nil).
	// It wires in the self-guard: a probe target pointed at the
	// gateway itself is as dangerous as a data-plane loop.
	Guard func(addr string) error

	now  func() time.Time
	dial func(ctx context.Context, t Target) (time.Duration, error)
}

// New builds a Monitor.
func New() *Monitor {
	return &Monitor{
		probes:    make(map[string]*ring),
		fw:        make(map[string]*ring),
		dns:       newRing(dnsCap),
		consec:    make(map[string]int),
		alerted:   make(map[string]bool),
		lastAlert: make(map[string]time.Time),
		traffic:   make(map[string]*egressBytes),
		kinds:     make(map[string]ProbeKind),
		now:       time.Now,
		dial:      dialProbe,
	}
}

// Run probes periodically until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	// Wait a little after startup so exits are ready, avoiding
	// boot-time false alarms.
	select {
	case <-ctx.Done():
		return
	case <-time.After(10 * time.Second):
	}
	m.probeOnce(ctx)
	t := time.NewTicker(ProbeInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.probeOnce(ctx)
		}
	}
}

// SaveLoop persists the aggregate snapshot every SaveInterval
// until ctx ends.
func (m *Monitor) SaveLoop(ctx context.Context) {
	t := time.NewTicker(SaveInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = m.Save()
		}
	}
}

func (m *Monitor) probeOnce(ctx context.Context) {
	if m.Targets == nil {
		return
	}
	targets := m.Targets()
	var wg sync.WaitGroup
	for _, tgt := range targets {
		if tgt.Addr == "" {
			continue
		}
		if m.Guard != nil {
			if err := m.Guard(tgt.Addr); err != nil {
				// The target is the gateway itself: skip
				// rather than record a failure — this is not
				// a link fault.
				continue
			}
			// The remote probe target goes through the self-guard
			// too: pointed at the gateway itself it downgrades
			// to a bridge probe instead of letting probe traffic
			// join a self-connection loop.
			if tgt.Remote != "" {
				if err := m.Guard(tgt.Remote); err != nil {
					tgt.Remote = ""
					tgt.Kind = ProbeKindBridge
				}
			}
		}
		wg.Add(1)
		go func(tgt Target) {
			defer wg.Done()
			dctx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			el, err := m.dial(dctx, tgt)
			m.recordProbe(tgt.Name, err == nil, el.Microseconds(), tgt.Kind)
		}(tgt)
	}
	wg.Wait()
}

// SetAlertPolicy adjusts the alert threshold and cooldown at
// runtime; zero values leave that item unchanged.
func (m *Monitor) SetAlertPolicy(after int, cooldown time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if after > 0 {
		m.AlertAfter = after
	}
	if cooldown > 0 {
		m.AlertCooldown = cooldown
	}
}

// AlertPolicy returns the effective alert threshold and cooldown.
func (m *Monitor) AlertPolicy() (after int, cooldown time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.alertAfter(), m.alertCooldown()
}

func (m *Monitor) alertAfter() int {
	if m.AlertAfter > 0 {
		return m.AlertAfter
	}
	return DefaultAlertAfter
}

func (m *Monitor) alertCooldown() time.Duration {
	if m.AlertCooldown > 0 {
		return m.AlertCooldown
	}
	return DefaultAlertCooldown
}

func (m *Monitor) recordProbe(name string, ok bool, us int64, kind ProbeKind) {
	now := m.now()
	var alert string
	m.mu.Lock()
	r := m.probes[name]
	if r == nil {
		r = newRing(probeCap)
		m.probes[name] = r
	}
	r.add(Sample{At: now, US: us, OK: ok})
	if kind != ProbeKindUnknown {
		m.kinds[name] = kind
	}
	if ok {
		if m.alerted[name] {
			m.alerted[name] = false
			alert = fmt.Sprintf("✅ 出口 <b>%s</b> 探测已恢复（%s）", name, FormatUS(us))
		}
		m.consec[name] = 0
	} else {
		m.consec[name]++
		if m.consec[name] == m.alertAfter() && !m.alerted[name] &&
			now.Sub(m.lastAlert[name]) >= m.alertCooldown() {
			m.alerted[name] = true
			m.lastAlert[name] = now
			alert = fmt.Sprintf("🚨 出口 <b>%s</b> 连续 %d 次探测失败，链路可能中断", name, m.alertAfter())
		}
	}
	notify := m.Notify
	disabled := m.Disabled
	m.mu.Unlock()
	if alert != "" && notify != nil && !disabled {
		notify(alert)
	}
}

// RecordForward records one real forwarding dial result (TCP and
// QUIC share it); latency is microseconds.
func (m *Monitor) RecordForward(egress string, ok bool, us int64) {
	if egress == "" {
		egress = "DIRECT"
	}
	m.mu.Lock()
	r := m.fw[egress]
	if r == nil {
		r = newRing(fwCap)
		m.fw[egress] = r
	}
	r.add(Sample{At: m.now(), US: us, OK: ok})
	m.mu.Unlock()
}

// RecordDNS records one DoT upstream query result, microseconds.
func (m *Monitor) RecordDNS(ok bool, us int64) {
	m.mu.Lock()
	m.dns.add(Sample{At: m.now(), US: us, OK: ok})
	m.mu.Unlock()
}

// AddEgressTraffic accumulates one exit's real forwarded bytes.
func (m *Monitor) AddEgressTraffic(egress string, up, down int64) {
	if egress == "" {
		egress = "DIRECT"
	}
	m.mu.Lock()
	t := m.traffic[egress]
	if t == nil {
		t = &egressBytes{}
		m.traffic[egress] = t
	}
	t.Up += up
	t.Down += down
	m.mu.Unlock()
}

// ForgetEgress drops a deleted exit's probes, forwarding, traffic
// and alert state. Not persisted; the caller calls it after the
// config is saved, and Snapshot / Save will no longer include it.
func (m *Monitor) ForgetEgress(name string) {
	if m == nil || name == "" {
		return
	}
	m.mu.Lock()
	delete(m.probes, name)
	delete(m.fw, name)
	delete(m.traffic, name)
	delete(m.kinds, name)
	delete(m.consec, name)
	delete(m.alerted, name)
	delete(m.lastAlert, name)
	m.mu.Unlock()
}

// EgressHealth is one exit's health summary.
type EgressHealth struct {
	Name      string
	Kind      ProbeKind
	Probe1h   Window
	Probe24h  Window
	Fw1h      Window
	UpBytes   int64
	DownBytes int64
}

// Health is the overall snapshot for the Bot / panel.
type Health struct {
	Egress              []EgressHealth
	ProbeTarget         string
	DNS1h               Window
	DNS24h              Window
	TCPActive, TCPMax   int
	QUICActive, QUICMax int
}

// Snapshot returns the current health snapshot.
func (m *Monitor) Snapshot() Health {
	now := m.now()
	h1 := now.Add(-time.Hour)
	h24 := now.Add(-24 * time.Hour)

	m.mu.Lock()
	names := make([]string, 0, len(m.probes))
	seen := make(map[string]bool, len(m.probes))
	for n := range m.probes {
		names = append(names, n)
		seen[n] = true
	}
	// Exits with real forwarding / traffic but no probe record
	// (e.g. DIRECT) still show up.
	for n := range m.fw {
		if !seen[n] {
			names = append(names, n)
			seen[n] = true
		}
	}
	for n := range m.traffic {
		if !seen[n] {
			names = append(names, n)
			seen[n] = true
		}
	}
	sort.Strings(names)
	var out Health
	out.ProbeTarget = m.ProbeTarget
	for _, n := range names {
		eh := EgressHealth{Name: n, Kind: m.kinds[n]}
		if r := m.probes[n]; r != nil {
			eh.Probe1h = summarize(r.since(h1))
			eh.Probe24h = summarize(r.since(h24))
		}
		if r := m.fw[n]; r != nil {
			eh.Fw1h = summarize(r.since(h1))
		}
		if t := m.traffic[n]; t != nil {
			eh.UpBytes, eh.DownBytes = t.Up, t.Down
		}
		out.Egress = append(out.Egress, eh)
	}
	out.DNS1h = summarize(m.dns.since(h1))
	out.DNS24h = summarize(m.dns.since(h24))
	m.mu.Unlock()

	if m.SniffActive != nil {
		out.TCPActive, out.TCPMax = m.SniffActive()
	}
	if m.QUICActive != nil {
		out.QUICActive, out.QUICMax = m.QUICActive()
	}
	return out
}

// Anomalies returns one exit's recent anomalous probe points
// (failed or notably slow), newest first, at most limit. "Slow"
// means 3x the 24h average and at least 200ms, so normal jitter on
// a low-latency exit is not flagged.
func (m *Monitor) Anomalies(name string, limit int) []Sample {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.probes[name]
	if r == nil {
		return nil
	}
	all := r.all()
	avg := summarize(all).AvgUS
	slow := avg * 3
	if slow < 200_000 {
		slow = 200_000
	}
	var out []Sample
	for i := len(all) - 1; i >= 0 && len(out) < limit; i-- {
		s := all[i]
		if !s.OK || s.US >= slow {
			out = append(out, s)
		}
	}
	return out
}
