package ruleset

import (
	"bufio"
	"io"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// CIDRSet stores IP prefixes for GEOIP decisions (5gpn-next
// ruleset/cidr.go model): v4/v6 kept apart, sorted by start address
// on Finalize. Match is a longest-prefix lookup over an index of
// masked prefixes (see Match): the old binary-search + 64-entry
// backtrack was unsound — prefixes are sorted by start address
// only, so a containing prefix can sit more than 64 entries before
// the insertion point and Match returned false for an address that
// is in the set (fail-open for block rules on nested user RULE-SETs).
type CIDRSet struct {
	mu sync.RWMutex
	v4 []netip.Prefix
	v6 []netip.Prefix
	// index is every masked prefix in the set, built by Finalize
	// (and kept in sync by AddRule/AddPrefix once built). Match
	// consults it by prefix length, longest first.
	index map[netip.Prefix]struct{}
}

// NewCIDRSet returns an empty set.
func NewCIDRSet() *CIDRSet { return &CIDRSet{} }

// Len returns the number of prefixes.
func (c *CIDRSet) Len() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.v4) + len(c.v6)
}

// AddRule accepts "1.2.3.0/24", a bare IP, or an "IP-CIDR,1.2.3.0/24"
// payload line.
func (c *CIDRSet) AddRule(raw string) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
		return
	}
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if i := strings.LastIndex(line, ","); i >= 0 {
		cand := strings.TrimSpace(line[i+1:])
		if strings.Contains(cand, "/") || strings.Contains(cand, ".") || strings.Contains(cand, ":") {
			if _, err := netip.ParsePrefix(cand); err == nil {
				line = cand
			} else if _, err := netip.ParseAddr(cand); err == nil {
				line = cand
			}
		}
	}
	if !strings.Contains(line, "/") {
		addr, err := netip.ParseAddr(line)
		if err != nil {
			return
		}
		line = addr.String() + "/" + strconv.Itoa(addr.BitLen())
	}
	p, err := netip.ParsePrefix(line)
	if err != nil {
		return
	}
	p = p.Masked()
	c.mu.Lock()
	defer c.mu.Unlock()
	if p.Addr().Is4() {
		c.v4 = append(c.v4, p)
	} else {
		c.v6 = append(c.v6, p)
	}
	if c.index != nil {
		c.index[p] = struct{}{}
	}
}

// AddPrefix inserts one already-parsed prefix.
func (c *CIDRSet) AddPrefix(p netip.Prefix) {
	if !p.IsValid() {
		return
	}
	p = p.Masked()
	c.mu.Lock()
	defer c.mu.Unlock()
	if p.Addr().Is4() {
		c.v4 = append(c.v4, p)
	} else {
		c.v6 = append(c.v6, p)
	}
	if c.index != nil {
		c.index[p] = struct{}{}
	}
}

// Finalize sorts by start address for Prefixes() and (re)builds
// the masked-prefix index Match uses; call once after loading.
// Match works without it (linear scan) but is slower on large
// unsorted input.
func (c *CIDRSet) Finalize() {
	c.mu.Lock()
	defer c.mu.Unlock()
	sortPrefixes(c.v4)
	sortPrefixes(c.v6)
	c.index = make(map[netip.Prefix]struct{}, len(c.v4)+len(c.v6))
	for _, p := range c.v4 {
		c.index[p] = struct{}{}
	}
	for _, p := range c.v6 {
		c.index[p] = struct{}{}
	}
}

func sortPrefixes(ps []netip.Prefix) {
	sort.Slice(ps, func(i, j int) bool { return ps[i].Addr().Less(ps[j].Addr()) })
}

// Match reports whether addr falls in the set: for each prefix
// length from longest to shortest, the addr masked to that length
// is looked up in the index. A containing prefix is found whatever
// its position in the sorted slice, unlike the old backtrack.
func (c *CIDRSet) Match(addr netip.Addr) bool {
	if c == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.index != nil {
		for bits := addr.BitLen(); bits >= 0; bits-- {
			if _, ok := c.index[netip.PrefixFrom(addr, bits).Masked()]; ok {
				return true
			}
		}
		return false
	}
	list := c.v4
	if addr.Is6() {
		list = c.v6
	}
	for _, p := range list {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Prefixes returns a copy of the stored prefixes (v4 then v6).
func (c *CIDRSet) Prefixes() []netip.Prefix {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]netip.Prefix, 0, len(c.v4)+len(c.v6))
	out = append(out, c.v4...)
	out = append(out, c.v6...)
	return out
}

// LoadCIDRSetFile reads a text CIDR list (one prefix per line). A
// missing file yields an empty set.
func LoadCIDRSetFile(path string) (*CIDRSet, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return NewCIDRSet(), nil
		}
		return nil, err
	}
	defer f.Close()
	return ParseCIDRSet(f)
}

// ParseCIDRSet reads prefix lines from r.
func ParseCIDRSet(r io.Reader) (*CIDRSet, error) {
	s := NewCIDRSet()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		s.AddRule(sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	s.Finalize()
	return s, nil
}

// --- adapters from the loaded Set (ruleset.Set) ----------------------

// DomainSet converts a loaded Set to the fast reverse-label tree
// (domain side only; nil when the set has no domain entries). The
// conversion is cached on the Set itself, so it dies with the Set.
func (s *Set) DomainSet() *DomainSet {
	if s == nil {
		return nil
	}
	if ds := s.cachedDomain.Load(); ds != nil {
		return ds
	}
	ds := NewDomainSet(nil)
	for _, k := range s.DomainKeys() {
		ds.AddRule(k)
	}
	if !s.cachedDomain.CompareAndSwap(nil, ds) {
		return s.cachedDomain.Load()
	}
	return ds
}

// CIDRSet converts a loaded Set to the fast prefix set (IP side
// only; nil when the set has no prefixes). The conversion is
// cached on the Set itself, so it dies with the Set.
func (s *Set) CIDRSet() *CIDRSet {
	if s == nil {
		return nil
	}
	if cs := s.cachedCIDR.Load(); cs != nil {
		return cs
	}
	cs := NewCIDRSet()
	for _, p := range s.Prefixes() {
		cs.AddPrefix(p)
	}
	cs.Finalize()
	if !s.cachedCIDR.CompareAndSwap(nil, cs) {
		return s.cachedCIDR.Load()
	}
	return cs
}

// HasDomain reports whether the set carries any domain entries.
func (s *Set) HasDomain() bool {
	if s == nil {
		return false
	}
	return s.Behavior == BehaviorDomain || s.Behavior == BehaviorClassical
}

// HasIP reports whether the set carries any IP prefixes.
func (s *Set) HasIP() bool {
	if s == nil {
		return false
	}
	return s.Behavior == BehaviorIPCIDR || s.Behavior == BehaviorClassical
}
