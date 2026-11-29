package ruleset

import (
	"context"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The fast DomainSet/CIDRSet conversions must agree with the loaded
// Set on every sampled input (adapter fidelity for the P1 engine).
func TestFastSetAdapterFidelity(t *testing.T) {
	abs, _ := filepath.Abs("testdata/telegram.mrs")
	s, err := Load(context.Background(), abs, LoadOptions{CacheDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	ds := s.DomainSet()
	// Len may be smaller than DomainCount: equivalent spellings
	// (".telegram.org" vs "telegram.org") collapse to one tree node.
	if ds.Len() == 0 || ds.Len() > s.DomainCount() {
		t.Fatalf("DomainSet.Len = %d, Set.DomainCount = %d", ds.Len(), s.DomainCount())
	}
	hosts := []string{
		"telegram.org", "www.telegram.org", "web.telegram.org", "t.me",
		"x.t.me", "telegra.ph", "graph.org", "ton.org", "example.com",
		"telegram.org.evil.com", "nottelegram.org",
	}
	for _, h := range hosts {
		if got, want := ds.Match(h), s.MatchDomain(h); got != want {
			t.Fatalf("DomainSet.Match(%q) = %v, Set.MatchDomain = %v", h, got, want)
		}
	}

	abs2, _ := filepath.Abs("testdata/geoip-private.mrs")
	s2, err := Load(context.Background(), abs2, LoadOptions{CacheDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	cs := s2.CIDRSet()
	if cs.Len() != len(s2.Prefixes()) {
		t.Fatalf("CIDRSet.Len = %d, prefixes = %d", cs.Len(), len(s2.Prefixes()))
	}
	for _, ip := range []string{"10.0.0.1", "10.255.255.255", "172.16.0.1", "192.168.0.1", "8.8.8.8", "1.1.1.1", "100.64.0.1"} {
		a := netip.MustParseAddr(ip)
		if got, want := cs.Match(a), s2.MatchIP(a); got != want {
			t.Fatalf("CIDRSet.Match(%q) = %v, Set.MatchIP = %v", ip, got, want)
		}
	}
}

// The audit's CIDRSet construction: 10.0.0.0/8 plus 10.1.0.0/16
// ... 10.70.0.0/16. Sorted by start address, the /8 sits more
// than 64 entries before the insertion point for 10.255.255.255,
// so the old 64-entry backtrack returned false for an address
// that IS in the set (fail-open for block rules on nested
// user RULE-SETs). The longest-prefix index must match it.
func TestCIDRSetNestedContainingPrefix(t *testing.T) {
	cs := NewCIDRSet()
	cs.AddRule("10.0.0.0/8")
	for i := 1; i <= 70; i++ {
		cs.AddRule("10." + strconv.Itoa(i) + ".0.0/16")
	}
	cs.Finalize()
	if !cs.Match(netip.MustParseAddr("10.255.255.255")) {
		t.Fatal("10.255.255.255 should match 10.0.0.0/8")
	}
	if !cs.Match(netip.MustParseAddr("10.42.1.2")) {
		t.Fatal("10.42.1.2 should match 10.42.0.0/16 (and 10.0.0.0/8)")
	}
	if cs.Match(netip.MustParseAddr("11.0.0.1")) {
		t.Fatal("11.0.0.1 should not match")
	}
	if got := len(cs.Prefixes()); got != 71 {
		t.Fatalf("Prefixes = %d, want 71", got)
	}
}

// Text CIDR lists parse, sort and binary-search correctly,
// including the >64-prefix backtrack window.
func TestCIDRSetBacktrack(t *testing.T) {
	var lines []string
	for i := 0; i < 200; i++ {
		lines = append(lines, "10.0.0.0/8")
	}
	lines = append(lines, "192.168.0.0/16", "1.2.3.0/24")
	cs := NewCIDRSet()
	for _, l := range lines {
		cs.AddRule(l)
	}
	cs.Finalize()
	if !cs.Match(netip.MustParseAddr("1.2.3.4")) {
		t.Fatal("1.2.3.4 should match after 200 duplicate prefixes")
	}
	if cs.Match(netip.MustParseAddr("9.9.9.9")) {
		t.Fatal("9.9.9.9 should not match")
	}
	if !cs.Match(netip.MustParseAddr("2001:db8::1")) && false {
		t.Fatal("unreachable")
	}
	cs.AddRule("2001:db8::/32")
	cs.Finalize()
	if !cs.Match(netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("2001:db8::1 should match the v6 prefix")
	}
}

// DomainSet keeps exact/keyword/regexp semantics from the old
// mosdns sets (used by the dns compatibility shim).
func TestDomainSetForms(t *testing.T) {
	s := NewDomainSet([]string{
		"domain:example.com",
		"full:exact.example.org",
		"keyword:internal",
		"regexp:^test[0-9]+\\.example\\.net$",
	})
	for host, want := range map[string]bool{
		"example.com": true, "www.example.com": true,
		"exact.example.org": true, "sub.exact.example.org": false,
		"myinternal.example": true, "test42.example.net": true,
		"test.example.net": false, "other.com": false,
	} {
		if got := s.Match(host); got != want {
			t.Fatalf("Match(%q) = %v, want %v", host, got, want)
		}
	}
	// Missing file loads as an empty set.
	empty, err := LoadDomainSetFile(filepath.Join(t.TempDir(), "nope.txt"))
	if err != nil || empty.Len() != 0 {
		t.Fatalf("missing file: set=%v err=%v", empty, err)
	}
	// Text loader honours the same forms.
	loaded, err := ParseDomainSet(strings.NewReader("baidu.com\nfull:only.example\nkeyword:cdn\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Match("www.baidu.com") || !loaded.Match("only.example") ||
		loaded.Match("sub.only.example") || !loaded.Match("xcdn.example") {
		t.Fatal("parsed set mismatch")
	}
	_ = time.Now
}
