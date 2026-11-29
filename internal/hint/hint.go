// Package hint is the shared DNS-rewrite hint table used by the Go
// ingress takeover paths (TCP SNI/Host sniffing and QUIC Initial
// sniffing). It records, per client IP, the domains the DoT pipeline
// most recently rewrote to the gateway IP, so a connection whose SNI
// or Host cannot be sniffed (e.g. WhatsApp Noise, QUIC without a
// complete ClientHello) can still be routed heuristically.
//
// Semantics mirror 5gpn-next internal/ingress/hint: TTL 30 seconds,
// at most 8 domains per client, at most 4096 clients. Lookup never
// consumes an entry: one app may open several connections to the same
// domain inside the window. A lookup inside the window may return the
// wrong domain when a client queried several proxy domains in quick
// succession; that is an accepted heuristic error, and a hint never
// overrides an explicitly sniffed hostname.
package hint

import (
	"net"
	"sync"
	"time"
)

// DefaultTTL is how long a hint entry stays usable.
const DefaultTTL = 30 * time.Second

// MaxHostsPerClient bounds the per-client history.
const MaxHostsPerClient = 8

// MaxClients bounds the table against forged source addresses.
const MaxClients = 4096

type entry struct {
	host string
	at   time.Time
}

type clientHistory struct {
	entries []entry // oldest first
	lastAdd time.Time
}

// Store is a concurrency-safe hint table.
type Store struct {
	mu      sync.Mutex
	ttl     time.Duration
	clients map[string]*clientHistory
}

// NewStore returns a Store with the given TTL (<=0 means DefaultTTL).
func NewStore(ttl time.Duration) *Store {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return &Store{ttl: ttl, clients: make(map[string]*clientHistory)}
}

// Add records that client recently resolved host to the gateway IP.
// Empty hosts and nil clients are ignored.
func (s *Store) Add(client net.IP, host string) {
	if len(client) == 0 || host == "" {
		return
	}
	key := client.String()
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.clients[key]
	if !ok {
		if len(s.clients) >= MaxClients {
			s.evictOldestLocked()
		}
		h = &clientHistory{}
		s.clients[key] = h
	}
	h.entries = append(h.entries, entry{host: host, at: now})
	h.lastAdd = now
	// Drop expired entries, then keep only the newest MaxHostsPerClient.
	kept := h.entries[:0]
	for _, e := range h.entries {
		if now.Sub(e.at) <= s.ttl {
			kept = append(kept, e)
		}
	}
	h.entries = kept
	if len(h.entries) > MaxHostsPerClient {
		h.entries = append([]entry(nil), h.entries[len(h.entries)-MaxHostsPerClient:]...)
	}
}

// Lookup returns the most recent unexpired hint for client, without
// consuming it. It reports false when there is none.
func (s *Store) Lookup(client net.IP) (string, bool) {
	if len(client) == 0 {
		return "", false
	}
	key := client.String()
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.clients[key]
	if !ok || len(h.entries) == 0 {
		return "", false
	}
	// Scan newest first; prune expired entries on the way. Entries
	// are appended in time order, so everything from the first fresh
	// entry onward is fresh and everything before it is expired.
	for i := len(h.entries) - 1; i >= 0; i-- {
		if now.Sub(h.entries[i].at) <= s.ttl {
			host := h.entries[i].host
			if i > 0 {
				h.entries = append([]entry(nil), h.entries[i:]...)
			}
			return host, true
		}
	}
	h.entries = h.entries[:0]
	return "", false
}

// Len returns the number of tracked clients (test/diagnostics aid).
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.clients)
}

func (s *Store) evictOldestLocked() {
	var oldestKey string
	var oldest time.Time
	for k, h := range s.clients {
		if oldestKey == "" || h.lastAdd.Before(oldest) {
			oldestKey, oldest = k, h.lastAdd
		}
	}
	if oldestKey != "" {
		delete(s.clients, oldestKey)
	}
}
