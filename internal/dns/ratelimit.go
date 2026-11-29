package dns

import (
	"sync"
	"sync/atomic"
	"time"
)

// publicRateLimiter is a per-source-IP token bucket for public
// (non-172.22) DoT queries (B1): it bounds how fast one IP can
// query the resolver, so relaxing the DoT gate does not reopen an
// abusable open resolver. One bucket per source IP, refilled at
// rate tokens/second up to burst; a query with no token available
// is refused and counted (see limitedCount). Idle buckets are
// dropped when the table grows past maxBuckets entries.
type publicRateLimiter struct {
	mu        sync.Mutex
	rate      float64 // tokens per second
	burst     float64
	buckets   map[string]*rateBucket
	limited   atomic.Uint64
	maxIdle   time.Duration
	maxBucket int
}

type rateBucket struct {
	tokens float64
	last   time.Time
}

func newPublicRateLimiter(perMin, burst int) *publicRateLimiter {
	if perMin <= 0 {
		perMin = DefaultPublicRatePerMin
	}
	if burst <= 0 {
		burst = DefaultPublicRateBurst
	}
	return &publicRateLimiter{
		rate:      float64(perMin) / 60,
		burst:     float64(burst),
		buckets:   map[string]*rateBucket{},
		maxIdle:   10 * time.Minute,
		maxBucket: 4096,
	}
}

// allow reports whether ip may make one more query now, consuming
// a token when it may.
func (l *publicRateLimiter) allow(ip string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[ip]
	if !ok {
		if len(l.buckets) >= l.maxBucket {
			l.sweepLocked(now)
		}
		// maxBucket is a hard cap: when the sweep freed
		// nothing, refuse the new IP instead of growing the
		// table without bound (one scanner must not pin
		// unbounded memory via fresh source IPs).
		if len(l.buckets) >= l.maxBucket {
			l.limited.Add(1)
			return false
		}
		b = &rateBucket{tokens: l.burst, last: now}
		l.buckets[ip] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		l.limited.Add(1)
		return false
	}
	b.tokens--
	return true
}

// sweepLocked drops buckets idle longer than maxIdle (caller holds mu).
func (l *publicRateLimiter) sweepLocked(now time.Time) {
	for ip, b := range l.buckets {
		if now.Sub(b.last) > l.maxIdle {
			delete(l.buckets, ip)
		}
	}
}

// limitedCount is the number of queries refused by the limiter.
func (l *publicRateLimiter) limitedCount() uint64 {
	return l.limited.Load()
}
