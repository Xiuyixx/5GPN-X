// Package ruleset loads and caches domain rule sets for the Go policy engine.
package ruleset

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// DomainSet stores domain rules in a reverse-label tree (5gpn-next
// ruleset/domain.go model), so Match walks labels instead of scanning
// the whole list: O(labels) per query even for a 110k-entry cn-domain
// list. It replaces the old dns.DomainSet O(n) full-table scan.
//
// Rule forms (clash / mihomo style):
//
//	example.com          suffix match (itself and all subdomains)
//	+.example.com        same
//	.example.com         same
//	full:example.com     exact match only
//	domain:example.com   suffix match
//	keyword:foo          substring match
//	regexp:...           regexp match (kept for the old mosdns sets)
type DomainSet struct {
	mu          sync.RWMutex
	root        *domainNode
	exact       map[string]struct{}
	keywords    []string
	regexps     []*regexp.Regexp
	count       int
	domainCount int // suffix + exact entries (excludes keywords/regexps)
}

type domainNode struct {
	// children is lazily allocated: most nodes are leaves, so an
	// empty map per leaf would waste most of the heap for a 100k set.
	children map[string]*domainNode
	// terminal means a suffix rule ends here.
	terminal bool
}

func newDomainNode() *domainNode { return &domainNode{} }

// NewDomainSet builds a set from bare domain lines (each a suffix rule).
func NewDomainSet(domains []string) *DomainSet {
	s := &DomainSet{root: newDomainNode(), exact: make(map[string]struct{})}
	for _, d := range domains {
		s.AddRule(d)
	}
	return s
}

// Len returns the number of loaded rules.
func (s *DomainSet) Len() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.count
}

// DomainAndExactLen returns the number of suffix + exact entries
// (keywords and regexps excluded), the historical Len() semantic
// the dns shim reports.
func (s *DomainSet) DomainAndExactLen() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.domainCount
}

// AddRule parses and inserts one rule line; empty lines and comments
// are ignored.
func (s *DomainSet) AddRule(raw string) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") ||
		strings.HasPrefix(line, "!") || strings.HasPrefix(line, "@") || strings.HasPrefix(line, "[") {
		return
	}
	// Strip a trailing comment (but keep the line for regexp: rules,
	// whose pattern may contain '#'; those are rare in our lists).
	if !strings.HasPrefix(line, "regexp:") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
			if line == "" {
				return
			}
		}
	}
	switch {
	case strings.HasPrefix(line, "keyword:"):
		kw := strings.ToLower(strings.TrimSpace(line[len("keyword:"):]))
		if kw == "" {
			return
		}
		s.mu.Lock()
		s.keywords = append(s.keywords, kw)
		s.count++
		s.mu.Unlock()
		return
	case strings.HasPrefix(line, "full:"):
		host := NormalizeHost(line[len("full:"):])
		if host == "" {
			return
		}
		s.mu.Lock()
		if _, ok := s.exact[host]; !ok {
			s.exact[host] = struct{}{}
			s.count++
			s.domainCount++
		}
		s.mu.Unlock()
		return
	case strings.HasPrefix(line, "regexp:"):
		if re, err := regexp.Compile(strings.TrimSpace(line[len("regexp:"):])); err == nil {
			s.mu.Lock()
			s.regexps = append(s.regexps, re)
			s.count++
			s.mu.Unlock()
		}
		return
	case strings.HasPrefix(line, "domain:"):
		line = line[len("domain:"):]
	case strings.HasPrefix(line, "+."):
		line = line[2:]
	case strings.HasPrefix(line, "+"):
		line = line[1:]
	case strings.HasPrefix(line, "."):
		line = line[1:]
	}
	// A "TYPE,value" payload line (classical lists) keeps only the value.
	if i := strings.IndexByte(line, ','); i >= 0 {
		kind := strings.ToUpper(strings.TrimSpace(line[:i]))
		if kind == "DOMAIN" || kind == "DOMAIN-SUFFIX" || kind == "HOST" || kind == "HOST-SUFFIX" {
			line = strings.TrimSpace(line[i+1:])
		}
	}
	host := NormalizeHost(line)
	if host == "" {
		return
	}
	// Strip GFWList-style decorations.
	host = strings.TrimPrefix(host, "||")
	host = strings.TrimPrefix(host, "*.")
	if host == "" {
		return
	}
	s.addSuffix(host)
}

func (s *DomainSet) addSuffix(host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.root
	for rem := host; rem != ""; {
		var l string
		if idx := strings.LastIndexByte(rem, '.'); idx >= 0 {
			l = rem[idx+1:]
			rem = rem[:idx]
		} else {
			l = rem
			rem = ""
		}
		if l == "" {
			continue
		}
		if cur.children == nil {
			cur.children = make(map[string]*domainNode)
		}
		next, ok := cur.children[l]
		if !ok {
			next = newDomainNode()
			cur.children[l] = next
		}
		cur = next
	}
	if !cur.terminal {
		cur.terminal = true
		s.count++
		s.domainCount++
	}
}

// Match reports whether host is in the set: exact, suffix (any
// terminal node on the reverse-label walk), keyword substring, or
// regexp. Hot path is allocation-free for already-lowercase hosts.
func (s *DomainSet) Match(domain string) bool {
	if s == nil {
		return false
	}
	h := NormalizeHost(domain)
	if h == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.exact[h]; ok {
		return true
	}
	cur := s.root
	for rem := h; rem != "" && cur != nil; {
		var l string
		if idx := strings.LastIndexByte(rem, '.'); idx >= 0 {
			l = rem[idx+1:]
			rem = rem[:idx]
		} else {
			l = rem
			rem = ""
		}
		if l == "" {
			continue
		}
		next, ok := cur.children[l]
		if !ok {
			break
		}
		cur = next
		if cur.terminal {
			return true
		}
	}
	for _, kw := range s.keywords {
		if strings.Contains(h, kw) {
			return true
		}
	}
	for _, re := range s.regexps {
		if re.MatchString(h) {
			return true
		}
	}
	return false
}

// NormalizeHost lower-cases a host, strips a trailing dot, a port and
// IPv6 brackets. Already-clean input is returned with zero allocation.
func NormalizeHost(s string) string {
	if s != "" && s[0] != '[' && s[len(s)-1] != '.' && s[len(s)-1] != ']' {
		clean := true
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c <= ' ' || (c >= 'A' && c <= 'Z') || c >= 0x80 {
				clean = false
				break
			}
		}
		if clean {
			return s
		}
	}
	h := strings.TrimSpace(strings.ToLower(s))
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return h
}

// LoadDomainSetFile reads a text domain list (one rule per line). A
// missing file yields an empty set, mirroring a fresh install with no
// list yet; any other read error is returned.
func LoadDomainSetFile(path string) (*DomainSet, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return NewDomainSet(nil), nil
		}
		return nil, err
	}
	defer f.Close()
	return ParseDomainSet(f)
}

// ParseDomainSet reads rule lines from r.
func ParseDomainSet(r io.Reader) (*DomainSet, error) {
	s := NewDomainSet(nil)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		s.AddRule(sc.Text())
	}
	return s, sc.Err()
}

func LoadFile(path string) (*DomainSet, error) {
	return LoadDomainSetFile(path)
}

func Fetch(ctx context.Context, client *http.Client, url, cacheDir, name string) (*DomainSet, error) {
	if client == nil {
		client = http.DefaultClient
	}
	if name == "" {
		return nil, fmt.Errorf("ruleset name is required")
	}
	path := filepath.Join(cacheDir, name+".list")
	if data, err := os.ReadFile(path); err == nil {
		return NewDomainSet(strings.Split(string(data), "\n")), nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ruleset HTTP %s", resp.Status)
	}
	data, err := readLimited(resp.Body, 8<<20)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(cacheDir, ".ruleset-*")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return nil, err
	}
	return NewDomainSet(strings.Split(string(data), "\n")), nil
}

func normalize(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimPrefix(value, "||")
	value = strings.TrimPrefix(value, "*.")
	return strings.TrimSuffix(value, ".")
}

func readLimited(r interface{ Read([]byte) (int, error) }, limit int64) ([]byte, error) {
	var out []byte
	buf := make([]byte, 32*1024)
	for int64(len(out)) <= limit {
		n, err := r.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			if int64(len(out)) > limit {
				return nil, fmt.Errorf("ruleset exceeds %d bytes", limit)
			}
			if err == io.EOF {
				return out, nil
			}
			return nil, err
		}
	}
	return nil, fmt.Errorf("ruleset exceeds %d bytes", limit)
}
