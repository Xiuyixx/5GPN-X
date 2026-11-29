package egress

import (
	"testing"
	"time"
)

func TestBadCacheMarkIsBadClear(t *testing.T) {
	c := NewBadCacheTTL(time.Minute, 16)
	if c.IsBad("example.com:443") {
		t.Fatal("fresh cache reports bad")
	}
	c.Mark("example.com:443")
	if !c.IsBad("example.com:443") {
		t.Fatal("marked target not bad")
	}
	if c.IsBad("other.example.com:443") {
		t.Fatal("unmarked target reported bad")
	}
	// A first byte clears the entry immediately.
	c.Clear("example.com:443")
	if c.IsBad("example.com:443") {
		t.Fatal("cleared target still bad")
	}
}

func TestBadCacheExpiry(t *testing.T) {
	c := NewBadCacheTTL(30*time.Millisecond, 16)
	c.Mark("example.com:443")
	if !c.IsBad("example.com:443") {
		t.Fatal("marked target not bad")
	}
	time.Sleep(60 * time.Millisecond)
	if c.IsBad("example.com:443") {
		t.Fatal("expired entry still bad")
	}
}

func TestBadCacheBounded(t *testing.T) {
	c := NewBadCacheTTL(time.Minute, 4)
	for i := 0; i < 10; i++ {
		c.Mark(string(rune('a'+i)) + ".example.com:443")
	}
	c.mu.Lock()
	n := len(c.m)
	c.mu.Unlock()
	if n > 4 {
		t.Fatalf("cache holds %d entries, want <= 4", n)
	}
}

func TestBadCacheDefaults(t *testing.T) {
	c := NewBadCache()
	if c.ttl != BadTTL {
		t.Fatalf("default TTL = %v, want %v", c.ttl, BadTTL)
	}
	if c.max != maxBadEntries {
		t.Fatalf("default max = %d, want %d", c.max, maxBadEntries)
	}
}
