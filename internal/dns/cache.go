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
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return CacheLookup{}, false
	}
	now := c.now()
	if now.Before(e.expiresAt) {
		return CacheLookup{Msg: e.msg.Copy()}, true
	}
	delete(c.entries, key)
	return CacheLookup{}, false
}

// Put stores resp under key. Only answers carrying records are
// stored: an empty NOERROR answer is not cached (see Cache), and a
// response whose answers all carry TTL 0 is not stored either. The
// TTL is the first answer record's TTL (0 < ttl < 3600, else 60 —
// the 5gpn-next rule). When full, expired entries are cleared
// first, then arbitrary entries are dropped until the prune target.
func (c *Cache) Put(key string, resp *mdns.Msg) {
	if c.maxSize <= 0 || resp == nil || len(resp.Answer) == 0 {
		return
	}
	ttl := cacheTTL(resp)
	if ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[key]; !ok && len(c.entries) >= c.maxSize {
		now := c.now()
		for k, e := range c.entries {
			if now.After(e.expiresAt) {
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
	c.entries[key] = &cacheEntry{msg: resp.Copy(), expiresAt: c.now().Add(time.Duration(ttl) * time.Second)}
}

// PurgeExpired drops entries past their TTL. The pipeline
// calls it from its 2-minute GC loop.
func (c *Cache) PurgeExpired() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, e := range c.entries {
		if now.After(e.expiresAt) {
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
	if len(resp.Answer) == 0 {
		return 0
	}
	ttl := resp.Answer[0].Header().Ttl
	if ttl == 0 || ttl >= 3600 {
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
