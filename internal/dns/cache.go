package dns

import (
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

// Cache is the DoT upstream cache (P4, 5gpn-next dot.go model):
// bounded (4096 entries, pruned to 3072 when full, 2-minute GC
// driven by the pipeline), TTL-aware. An expired entry is a miss:
// there is no serve-stale (5gpn-next never serves stale; a stale
// answer could hand the phone a dead CDN edge IP for up to 5
// minutes after expiry).
//
// Failures are never cached (no negative caching): an empty
// NOERROR answer, a SERVFAIL, or a transport error is not stored,
// so one bad upstream answer cannot poison every client (the old
// cache stored empty answers for 60s and lazy-served them for
// another 300s).
type Cache struct {
	mu      sync.Mutex
	maxSize int
	now     func() time.Time
	entries map[string]*cacheEntry
}

type cacheEntry struct {
	msg       *mdns.Msg
	storedAt  time.Time
	expiresAt time.Time
}

// NewCache creates a cache holding at most maxSize entries. A maxSize
// <= 0 disables caching (every lookup is a miss).
func NewCache(maxSize int) *Cache {
	return &Cache{maxSize: maxSize, now: time.Now, entries: map[string]*cacheEntry{}}
}

// CacheLookup is the result of Get.
type CacheLookup struct {
	Msg *mdns.Msg // deep copy; safe for the caller to mutate
	// Stale / NeedsRefresh are retained for API compatibility but
	// are never set: expired entries are a miss (no serve-stale).
	Stale        bool
	NeedsRefresh bool
}

// Get returns the cached response for key, if any. An entry past
// its TTL is dropped and reported as a miss.
func (c *Cache) Get(key string) (CacheLookup, bool) {
	if c.maxSize <= 0 {
		return CacheLookup{}, false
	}
	c.mu.Lock()
	e := c.entries[key]
	if e == nil {
		c.mu.Unlock()
		return CacheLookup{}, false
	}
	now := c.now()
	if !now.Before(e.expiresAt) {
		delete(c.entries, key)
		c.mu.Unlock()
		return CacheLookup{}, false
	}
	c.mu.Unlock()

	// Stored messages are immutable. Copy outside the lock and age each
	// record independently; OPT's TTL field is EDNS metadata.
	msg := e.msg.Copy()
	age := uint32(max(0, now.Sub(e.storedAt)/time.Second))
	for _, section := range [][]mdns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			h := rr.Header()
			if h.Rrtype != mdns.TypeOPT {
				h.Ttl -= min(h.Ttl, age)
			}
		}
	}
	return CacheLookup{Msg: msg}, true
}

// Put stores an independent snapshot of a complete positive response.
func (c *Cache) Put(key string, resp *mdns.Msg) {
	if c.maxSize > 0 && cacheTTL(resp) > 0 {
		c.putImmutable(key, resp.Copy())
	}
}

// putImmutable shares the read-only response with singleflight waiters.
func (c *Cache) putImmutable(key string, resp *mdns.Msg) {
	ttl := cacheTTL(resp)
	if c.maxSize <= 0 || ttl == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if _, ok := c.entries[key]; !ok && len(c.entries) >= c.maxSize {
		for k, e := range c.entries {
			if !now.Before(e.expiresAt) {
				delete(c.entries, k)
			}
		}
		// Prune target: 3072 for the production 4096-entry
		// cache; a smaller cache prunes to maxSize-1 so the new
		// entry still fits.
		target := DefaultDOTCachePruneTo
		if target >= c.maxSize {
			target = c.maxSize - 1
		}
		if target < 0 {
			target = 0
		}
		for k := range c.entries {
			if len(c.entries) <= target {
				break
			}
			delete(c.entries, k)
		}
	}
	c.entries[key] = &cacheEntry{msg: resp, storedAt: now, expiresAt: now.Add(time.Duration(ttl) * time.Second)}
}

// PurgeExpired drops entries past their TTL. The pipeline
// calls it from its 2-minute GC loop.
func (c *Cache) PurgeExpired() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, e := range c.entries {
		if !now.Before(e.expiresAt) {
			delete(c.entries, k)
		}
	}
}

// Len returns the number of stored entries.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func cacheTTL(resp *mdns.Msg) uint32 {
	if resp == nil || resp.Truncated || resp.Rcode != mdns.RcodeSuccess || len(resp.Answer) == 0 {
		return 0
	}
	ttl := resp.Answer[0].Header().Ttl
	for _, rr := range resp.Answer[1:] {
		ttl = min(ttl, rr.Header().Ttl)
	}
	// Keep the existing conservative lifetime for very long answers.
	if ttl >= 3600 {
		return 60
	}
	return ttl
}

// CacheKey is the cache key: lower-cased qname + qtype (+ qclass
// when it is not IN).
func CacheKey(name string, qtype, qclass uint16) string {
	key := normalizeDomain(name) + "/" + mdns.TypeToString[qtype]
	if qclass != mdns.ClassINET {
		key += "/" + mdns.ClassToString[qclass]
	}
	return key
}
