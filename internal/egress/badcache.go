// BadCache: the bad-target cache, shared by the TCP gateway and the
// SOCKS5 dialers (5gpn-next internal/egress/badcache.go, converged
// here so there is exactly one implementation; the gateway's old
// inline badTargets in internal/ingress/stats.go is gone).
//
// Only ONE kind of failure is recorded: a first-byte timeout (the
// upstream accepted the connection and then stayed silent). That is
// a deterministic "this target is unresponsive through this exit"
// signal. Ordinary dial errors are NOT cached: the client perceives
// them immediately and can retry on its own.
//
// A marked target fails fast with ErrRecentlyDead for BadTTL, and a
// first byte from the target clears it at once, so a recovered
// target is usable again without waiting out the TTL.
package egress

import (
	"errors"
	"sync"
	"time"
)

// BadTTL is how long a first-byte-timeout target stays in the bad
// cache: long enough to cover one login/reconnect round of an app
// polling several edge IPs, short enough that a transient flap is
// not mistaken for a dead target for long.
const BadTTL = 3 * time.Minute

// maxBadEntries bounds the cache so random targets cannot grow it
// without limit.
const maxBadEntries = 2048

// ErrRecentlyDead marks a dial that fast-failed because the target
// recently timed out on its first byte.
var ErrRecentlyDead = errors.New("target recently unresponsive")

// BadCache records targets confirmed unresponsive by a first-byte
// timeout.
type BadCache struct {
	mu  sync.Mutex
	ttl time.Duration
	max int
	m   map[string]time.Time // target -> expiry
}

// NewBadCache returns a cache with the production TTL (3m) and cap
// (2048 entries).
func NewBadCache() *BadCache {
	return NewBadCacheTTL(BadTTL, maxBadEntries)
}

// NewBadCacheTTL returns a cache with an explicit TTL / cap (tests
// use a short TTL; production uses NewBadCache).
func NewBadCacheTTL(ttl time.Duration, max int) *BadCache {
	if ttl <= 0 {
		ttl = BadTTL
	}
	if max <= 0 {
		max = maxBadEntries
	}
	return &BadCache{ttl: ttl, max: max, m: make(map[string]time.Time)}
}

// Mark records target as confirmed unresponsive.
func (c *BadCache) Mark(target string) {
	if target == "" {
		return
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max {
		for k, exp := range c.m {
			if now.After(exp) {
				delete(c.m, k)
			}
		}
		for k := range c.m {
			if len(c.m) < c.max {
				break
			}
			delete(c.m, k)
		}
	}
	c.m[target] = now.Add(c.ttl)
}

// IsBad reports whether target is currently cached as bad; expired
// entries are removed on access.
func (c *BadCache) IsBad(target string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	exp, ok := c.m[target]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(c.m, target)
		return false
	}
	return true
}

// Clear removes target from the cache (call on first byte: the
// target just proved itself usable).
func (c *BadCache) Clear(target string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, target)
}
