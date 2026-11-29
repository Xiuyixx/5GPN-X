package dns

import (
	"testing"
	"time"
)

// maxBucket is a hard cap: when the table is full and the sweep
// frees nothing, a new source IP is refused instead of being
// inserted anyway (an unbounded table under a scanner spraying
// fresh source IPs).
func TestPublicRateLimiterMaxBucketIsHardCap(t *testing.T) {
	l := newPublicRateLimiter(60, 30)
	l.maxBucket = 2
	if !l.allow("10.0.0.1") || !l.allow("10.0.0.2") {
		t.Fatal("first two IPs must be allowed")
	}
	if l.allow("10.0.0.3") {
		t.Fatal("third IP allowed past a full maxBucket table")
	}
	if got := l.limitedCount(); got != 1 {
		t.Fatalf("limitedCount = %d, want 1", got)
	}
	if len(l.buckets) != 2 {
		t.Fatalf("buckets = %d, want 2 (cap)", len(l.buckets))
	}
	// An idle bucket (past maxIdle) is swept, so a new IP is
	// admitted again once room frees up.
	l.mu.Lock()
	l.buckets["10.0.0.1"].last = time.Now().Add(-2 * l.maxIdle)
	l.mu.Unlock()
	if !l.allow("10.0.0.3") {
		t.Fatal("new IP refused after the sweep freed an idle bucket")
	}
}
