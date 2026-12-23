package dns

import (
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func testCacheMsg(ttl uint32) *mdns.Msg {
	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	resp := new(mdns.Msg)
	resp.SetReply(req)
	resp.Answer = []mdns.RR{&mdns.A{
		Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: ttl},
	}}
	return resp
}

func TestCacheFreshAndExpired(t *testing.T) {
	now := time.Now()
	c := NewCache(10)
	c.now = func() time.Time { return now }

	c.Put("example.com/A", testCacheMsg(60))
	if hit, ok := c.Get("example.com/A"); !ok || hit.Stale || hit.NeedsRefresh {
		t.Fatalf("fresh Get = %+v ok=%v, want fresh hit", hit, ok)
	}
	// Past TTL: a miss, not a stale serve (D7-04, 5gpn-next:
	// expired entries are re-queried synchronously).
	now = now.Add(61 * time.Second)
	if _, ok := c.Get("example.com/A"); ok {
		t.Fatal("expired Get must be a miss (no serve-stale)")
	}
}

func TestCacheMinTTLAndEviction(t *testing.T) {
	c := NewCache(2)
	c.Put("a/A", testCacheMsg(60))
	c.Put("b/A", testCacheMsg(60))
	c.Put("c/A", testCacheMsg(60)) // prunes to maxSize-1, then stores c
	if c.Len() != 2 {
		t.Fatalf("Len = %d, want 2", c.Len())
	}
	if _, ok := c.Get("c/A"); !ok {
		t.Fatal("newest entry must be cached")
	}
	_, aOK := c.Get("a/A")
	_, bOK := c.Get("b/A")
	if aOK && bOK {
		t.Fatal("one of the two older entries must have been pruned")
	}
	c2 := NewCache(10)
	c2.Put("x/A", testCacheMsg(0))
	if _, ok := c2.Get("x/A"); ok {
		t.Fatal("TTL 0 response must not be cached")
	}
	// Empty answers are not stored (no negative caching).
	c3 := NewCache(10)
	empty := new(mdns.Msg)
	empty.SetReply(testCacheMsg(60))
	empty.Answer = nil
	c3.Put("y/A", empty)
	if c3.Len() != 0 {
		t.Fatal("empty NOERROR response must not be cached")
	}
	// A disabled cache (size 0) never hits.
	c4 := NewCache(0)
	c4.Put("x/A", testCacheMsg(60))
	if _, ok := c4.Get("x/A"); ok {
		t.Fatal("size-0 cache must never hit")
	}
}

func TestCacheKey(t *testing.T) {
	if CacheKey("Example.COM.", mdns.TypeA, mdns.ClassINET) != "example.com/A" {
		t.Fatalf("CacheKey = %q", CacheKey("Example.COM.", mdns.TypeA, mdns.ClassINET))
	}
	if CacheKey("example.com.", mdns.TypeA, mdns.ClassINET) == CacheKey("example.com.", mdns.TypeMX, mdns.ClassINET) {
		t.Fatal("different qtypes must have different cache keys")
	}
}

func TestCacheShortestTTLAgingAndOwnership(t *testing.T) {
	now := time.Unix(100, 0)
	c := NewCache(10)
	c.now = func() time.Time { return now }
	m := testCacheMsg(60)
	m.Answer = append(m.Answer, testCacheMsg(4).Answer[0])
	m.Ns = testCacheMsg(12).Answer
	m.Extra = testCacheMsg(1).Answer
	m.SetEdns0(1232, true)
	flags := m.IsEdns0().Hdr.Ttl
	c.Put("k", m)
	m.Answer[0].Header().Ttl = 99
	now = now.Add(2 * time.Second)
	for range 2 {
		hit, ok := c.Get("k")
		r := hit.Msg
		if !ok || r.Answer[0].Header().Ttl != 58 || r.Answer[1].Header().Ttl != 2 || r.Ns[0].Header().Ttl != 10 || r.Extra[0].Header().Ttl != 0 || r.IsEdns0().Hdr.Ttl != flags {
			t.Fatalf("aged response: %v", r)
		}
		r.Answer[0].Header().Ttl = 100
	}
	now = now.Add(2 * time.Second)
	if _, ok := c.Get("k"); ok {
		t.Fatal("hit at shortest answer expiry")
	}
	m.Answer[1].Header().Ttl = 0
	c.Put("zero", m)
	m.Answer[1].Header().Ttl = 4
	m.Truncated = true
	c.Put("tc", m)
	m.Truncated = false
	for _, code := range []int{mdns.RcodeNameError, mdns.RcodeServerFailure} {
		m.Rcode = code
		c.Put("error", m)
	}
	if c.Len() != 0 {
		t.Fatal("cached mixed-zero TTL, partial or negative response")
	}
}
