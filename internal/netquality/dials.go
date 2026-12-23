package netquality

import "sync"

// Dials stores no addresses or target domains. Each view partitions one ring.
type Dials struct {
	mu          sync.Mutex
	events      [Samples]dial
	next, count int
}
type dial struct {
	route, source, reason string
	ms                    int64
}
type Breakdown struct {
	Routes, Sources map[string]Summary
	Reasons         map[string]int
	Attempted       Summary
}

func (d *Dials) Record(route, source, reason string, ms int64) {
	if reason != "ok" {
		ms = -1
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events[d.next] = dial{route, source, reason, ms}
	d.next = (d.next + 1) % Samples
	d.count = min(d.count+1, Samples)
}
func (d *Dials) Snapshot() (Summary, *Breakdown) {
	d.mu.Lock()
	events := append([]dial(nil), d.events[:d.count]...)
	d.mu.Unlock()
	b := &Breakdown{Routes: map[string]Summary{}, Sources: map[string]Summary{}, Reasons: map[string]int{}}
	routes, sources := map[string][]int64{}, map[string][]int64{}
	var all, attempts []int64
	for _, e := range events {
		all = append(all, e.ms)
		sources[e.source] = append(sources[e.source], e.ms)
		if e.reason != "ok" {
			b.Reasons[e.reason]++
		}
		switch e.reason {
		case "recently-dead", "self-blocked", "non-public", "no-ipv6":
			continue
		}
		attempts = append(attempts, e.ms)
		routes[e.route] = append(routes[e.route], e.ms)
	}
	for k, v := range routes {
		b.Routes[k] = summarize(v)
	}
	for k, v := range sources {
		b.Sources[k] = summarize(v)
	}
	b.Attempted = summarize(attempts)
	return summarize(all), b
}
