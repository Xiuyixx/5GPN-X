package ruleset

import (
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
)

// Set is a loaded rule set: either a domain set (suffix/exact/keyword
// patterns, or a decoded .mrs domain trie) or an IP CIDR set.
type Set struct {
	Behavior Behavior
	// Domain side.
	domains  *domainTrie // decoded .mrs trie, if any
	suffixes map[string]struct{}
	exact    map[string]struct{}
	keywords []string
	// IP side.
	prefixes []netip.Prefix
	// Payload is the classical payload this set was built from
	// ("TYPE,value" lines), when applicable.
	Payload []string
	// Source is the URL or path the set was loaded from.
	Source string
	// CachedPath is the content-addressed cache file, when cached.
	CachedPath string
	// Fast-set conversions are cached on the Set itself (not in a
	// package-level map keyed by *Set, which was never evicted):
	// they die with the Set, and a Set is immutable once loaded
	// so the conversion never goes stale.
	cachedDomain atomic.Pointer[DomainSet]
	cachedCIDR   atomic.Pointer[CIDRSet]
}

// MatchDomain reports whether domain matches the set (domain or
// classical behaviour). Matching is case-insensitive; a trailing dot
// is ignored.
func (s *Set) MatchDomain(domain string) bool {
	if s == nil || (s.Behavior != BehaviorDomain && s.Behavior != BehaviorClassical) {
		return false
	}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return false
	}
	if s.domains != nil && s.domains.Has(domain) {
		return true
	}
	if _, ok := s.exact[domain]; ok {
		return true
	}
	for d := domain; ; {
		if _, ok := s.suffixes[d]; ok {
			return true
		}
		if i := strings.IndexByte(d, '.'); i >= 0 {
			d = d[i+1:]
		} else {
			break
		}
	}
	for _, kw := range s.keywords {
		if strings.Contains(domain, kw) {
			return true
		}
	}
	return false
}

// MatchIP reports whether ip is in the set (ipcidr or classical
// behaviour).
func (s *Set) MatchIP(ip netip.Addr) bool {
	if s == nil || (s.Behavior != BehaviorIPCIDR && s.Behavior != BehaviorClassical) || !ip.IsValid() {
		return false
	}
	for _, p := range s.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// DomainCount returns the number of domain entries (trie keys or
// text entries).
func (s *Set) DomainCount() int {
	if s == nil {
		return 0
	}
	if s.domains != nil {
		return len(s.domains.Keys())
	}
	return len(s.suffixes) + len(s.exact) + len(s.keywords)
}

// Prefixes returns the IP prefixes of an ipcidr set.
func (s *Set) Prefixes() []netip.Prefix {
	if s == nil {
		return nil
	}
	return append([]netip.Prefix(nil), s.prefixes...)
}

// DomainKeys returns the domain patterns of a domain set (trie keys
// or text entries, sorted).
func (s *Set) DomainKeys() []string {
	if s == nil {
		return nil
	}
	if s.domains != nil {
		return s.domains.Keys()
	}
	out := make([]string, 0, len(s.suffixes)+len(s.exact))
	for d := range s.suffixes {
		out = append(out, "."+d)
	}
	for d := range s.exact {
		// Keep the exact-only meaning through the round-trip:
		// Set.DomainSet() feeds these back into DomainSet.AddRule,
		// which would read a bare domain as a suffix rule.
		out = append(out, "full:"+d)
	}
	for _, kw := range s.keywords {
		out = append(out, "keyword:"+kw)
	}
	sort.Strings(out)
	return out
}
