// Rule-set loading: remote .mrs / text / yaml and local files, with a
// sha256 content-addressed cache. This ports the loading half of
// lib/mihomo-router-config.py (add_ruleset, cache_content,
// parse_classical_rules) to Go; sing-box .srs is rejected, as in the
// original.
package ruleset

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DefaultCacheDir is the content-addressed rule-set cache
// (PGW_RULESET_CACHE in the original).
const DefaultCacheDir = "/etc/5gpn/rulesets"

// GeositeURL is the MetaCubeX meta-rules-dat direct link for a
// geosite text list (5gpn-next form: the same "<list>.list" the app
// lists use). The old .mrs binary form is gone: a GEOSITE line is
// folded to RULE-SET at parse time and loads from this text list.
func GeositeURL(name string) string {
	return "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/" + strings.ToLower(name) + ".list"
}

// GeoipURL is the direct link for a geoip text list. CN comes from
// the Loyalsoldier list, the same source as the builtin geoip:cn
// set (5gpn-next's default); other country codes fall back to the
// MetaCubeX geoip text list. Only CN is accepted by the rule
// normaliser, so the fallback is defensive.
func GeoipURL(name string) string {
	if strings.EqualFold(name, "cn") {
		return BuiltinGeoIPCNURL
	}
	return "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/" + strings.ToLower(name) + ".list"
}

// IsManagerSetName reports whether a RULE-SET name is loaded by the
// manager into the engine's registry (the domestic sets and the app
// community lists), rather than downloaded by the rules store as a
// geosite list. Such a rule defers to the engine's registered set:
// when the set is not loaded (an app whose list has not downloaded
// yet) the engine skips the rule and logs it.
func IsManagerSetName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == BuiltinCNDomainName {
		return true
	}
	if strings.HasPrefix(low, "app-") || strings.HasPrefix(low, "geoip:") {
		return true
	}
	return false
}

// CacheDir resolves the rule-set cache directory: explicit dir, then
// PGW_RULESET_CACHE, then DefaultCacheDir.
func CacheDir(dir string) string {
	if dir != "" {
		return dir
	}
	if v := os.Getenv("PGW_RULESET_CACHE"); v != "" {
		return v
	}
	return DefaultCacheDir
}

// CacheContent publishes content under its sha256 hex name plus suffix
// (cache_content in the original): atomic tmp+rename+fsync, then a
// re-read that verifies the published bytes match. An existing entry
// with the same name is verified and reused.
func CacheContent(dir string, content []byte, suffix string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	sum := sha256.Sum256(content)
	path := filepath.Join(dir, hex.EncodeToString(sum[:])+suffix)
	if _, err := os.Stat(path); err == nil {
		if err := verifyContent(path, content); err != nil {
			return "", err
		}
		return path, nil
	}
	tmp, err := os.CreateTemp(dir, ".ruleset-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, path); err != nil {
		// Another writer may have published the same content first.
		if _, statErr := os.Stat(path); statErr == nil {
			if err := verifyContent(path, content); err != nil {
				return "", err
			}
			return path, nil
		}
		return "", err
	}
	if err := verifyContent(path, content); err != nil {
		return "", err
	}
	return path, nil
}

func verifyContent(path string, content []byte) error {
	got, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytesEqual(got, content) {
		return fmt.Errorf("rule-set cache content mismatch: %s", path)
	}
	return nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// domainRe is DOMAIN_RE from the original: a bare domain. The dot
// groups are optional so a single-label entry ("cn", "sohu", "top")
// is kept: as a suffix rule it matches the whole TLD, which is
// exactly what the Loyalsoldier direct-list intends with its bare
// "cn" line (every .cn domain is domestic).
var domainRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9_-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9_-]*[A-Za-z0-9])?)*$`)

var leadingDashRe = regexp.MustCompile(`^-\s*`)
var leadingStarDotRe = regexp.MustCompile(`^[*+]?\.`)

// ParseClassical parses a classical text/yaml rule list into payload
// lines ("TYPE,value"), porting parse_classical_rules. HOST-* kinds
// are normalised to DOMAIN-*, bare domains become DOMAIN-SUFFIX,
// IP-CIDR lines are validated and normalised, and the result is
// deduplicated preserving order.
func ParseClassical(text string) []string {
	var payload []string
	seen := map[string]struct{}{}
	add := func(s string) {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			payload = append(payload, s)
		}
	}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.Trim(strings.TrimSpace(raw), "'\"")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") ||
			strings.HasPrefix(line, "!") || strings.HasPrefix(line, "payload:") {
			continue
		}
		line = leadingDashRe.ReplaceAllString(line, "")
		line = strings.Trim(strings.TrimSpace(line), "'\"")
		if line == "" {
			continue
		}
		if strings.Contains(line, ",") {
			parts := strings.Split(line, ",")
			for i := range parts {
				parts[i] = strings.Trim(strings.TrimSpace(parts[i]), "'\"")
			}
			kind := strings.ToUpper(strings.ReplaceAll(parts[0], "_", "-"))
			switch kind {
			case "DOMAIN", "HOST", "FULL", "DOMAIN-SUFFIX", "HOST-SUFFIX", "DOMAIN-KEYWORD", "HOST-KEYWORD":
				if len(parts) >= 2 {
					normalized := map[string]string{
						"HOST": "DOMAIN", "FULL": "DOMAIN", "HOST-SUFFIX": "DOMAIN-SUFFIX", "HOST-KEYWORD": "DOMAIN-KEYWORD",
					}[kind]
					if normalized == "" {
						normalized = kind
					}
					add(normalized + "," + parts[1])
				}
			case "IP-CIDR", "IP-CIDR6":
				if len(parts) >= 2 {
					if p, err := netip.ParsePrefix(parts[1]); err == nil {
						add(kind + "," + p.Masked().String())
					}
				}
			}
		} else {
			// Bare forms (no comma): a "full:" / "domain:" /
			// "keyword:" rule, a bare CIDR/IP prefix, or a bare
			// domain. The bare CIDR form is what the Loyalsoldier
			// geoip text lists use (one prefix per line); dropping
			// it would make a whole geoip list parse to nothing.
			// The "full:" form is what direct-list.txt uses for its
			// exact-only entries (562 of them).
			addBareLine(line, add)
		}
	}
	return payload
}

// addBareLine parses one comma-free classical line: a "full:" /
// "domain:" / "keyword:" rule, a bare CIDR/IP prefix, or a bare
// domain. Anything else (e.g. "not a domain") is dropped.
func addBareLine(line string, add func(string)) {
	switch {
	case strings.HasPrefix(line, "full:"):
		host := strings.ToLower(strings.TrimRight(strings.TrimSpace(line[len("full:"):]), "."))
		if domainRe.MatchString(host) {
			add("DOMAIN," + host)
		}
	case strings.HasPrefix(line, "domain:"):
		host := strings.ToLower(strings.TrimRight(strings.TrimSpace(line[len("domain:"):]), "."))
		if domainRe.MatchString(host) {
			add("DOMAIN-SUFFIX," + host)
		}
	case strings.HasPrefix(line, "domain-suffix:"):
		host := strings.ToLower(strings.TrimRight(strings.TrimSpace(line[len("domain-suffix:"):]), "."))
		if domainRe.MatchString(host) {
			add("DOMAIN-SUFFIX," + host)
		}
	case strings.HasPrefix(line, "keyword:"):
		if kw := strings.ToLower(strings.TrimSpace(line[len("keyword:"):])); kw != "" {
			add("DOMAIN-KEYWORD," + kw)
		}
	default:
		if p, err := netip.ParsePrefix(line); err == nil {
			if p.Addr().Is6() {
				add("IP-CIDR6," + p.Masked().String())
			} else {
				add("IP-CIDR," + p.Masked().String())
			}
			return
		}
		if a, err := netip.ParseAddr(line); err == nil {
			if a.Is6() {
				add("IP-CIDR6," + a.String() + "/128")
			} else {
				add("IP-CIDR," + a.String() + "/32")
			}
			return
		}
		domain := leadingStarDotRe.ReplaceAllString(line, "")
		domain = strings.TrimRight(domain, ".")
		if domainRe.MatchString(domain) {
			add("DOMAIN-SUFFIX," + domain)
		}
	}
}

// SetFromPayload builds a Set from classical payload lines. The
// behaviour follows the content: domain-only, ipcidr-only, or
// classical (mixed).
func SetFromPayload(payload []string) *Set {
	s := &Set{Behavior: BehaviorClassical}
	hasDomain, hasIP := false, false
	for _, line := range payload {
		parts := strings.SplitN(line, ",", 2)
		if len(parts) != 2 {
			continue
		}
		kind, value := parts[0], parts[1]
		switch kind {
		case "DOMAIN":
			if s.exact == nil {
				s.exact = map[string]struct{}{}
			}
			s.exact[strings.ToLower(strings.TrimSuffix(value, "."))] = struct{}{}
			hasDomain = true
		case "DOMAIN-SUFFIX":
			if s.suffixes == nil {
				s.suffixes = map[string]struct{}{}
			}
			s.suffixes[strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(value, "."), "."))] = struct{}{}
			hasDomain = true
		case "DOMAIN-KEYWORD":
			s.keywords = append(s.keywords, strings.ToLower(value))
			hasDomain = true
		case "IP-CIDR", "IP-CIDR6":
			if p, err := netip.ParsePrefix(value); err == nil {
				s.prefixes = append(s.prefixes, p.Masked())
				hasIP = true
			}
		}
	}
	s.Payload = append([]string(nil), payload...)
	switch {
	case hasDomain && hasIP:
		s.Behavior = BehaviorClassical
	case hasDomain:
		s.Behavior = BehaviorDomain
	case hasIP:
		s.Behavior = BehaviorIPCIDR
	default:
		s.Behavior = BehaviorClassical
	}
	return s
}

// LoadOptions configures Load.
type LoadOptions struct {
	// Client performs remote fetches; nil uses a client with a
	// 10s timeout (never http.DefaultClient, which has no timeout
	// at all and let one dead host hang a whole SIGHUP reload).
	Client *http.Client
	// CacheDir overrides PGW_RULESET_CACHE / DefaultCacheDir.
	CacheDir string
}

// defaultLoadClient is the client Load uses when none is supplied:
// bounded, so a dead rule-set host cannot hang a reload forever
// (the caller's ctx — 10s for a whole CompileTable — bounds it
// further; this is the per-request backstop).
var defaultLoadClient = &http.Client{Timeout: 10 * time.Second}

// Load loads a rule set from a remote http(s) URL or an absolute local
// path, mirroring add_ruleset. The source may carry a behaviour hint
// fragment (#domain, #ipcidr, #classical); .srs is rejected. Local
// .mrs files are published to the content-addressed cache and local
// classical text is cached as a payload JSON file; remote sources are
// fetched and parsed directly.
func Load(ctx context.Context, source string, opts LoadOptions) (*Set, error) {
	client := opts.Client
	if client == nil {
		client = defaultLoadClient
	}
	base, hint, err := splitFragment(source)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(strings.ToLower(base), ".srs") {
		return nil, fmt.Errorf("sing-box .srs rule-sets are unsupported; use mihomo .mrs, text, or YAML")
	}
	if strings.HasPrefix(base, "http://") || strings.HasPrefix(base, "https://") {
		return loadRemote(ctx, client, base, hint, CacheDir(opts.CacheDir))
	}
	return loadLocal(base, hint, CacheDir(opts.CacheDir))
}

// splitFragment splits a source into its base and a lower-cased
// behaviour hint from the URL fragment. The hint must be empty,
// domain, ipcidr, or classical.
func splitFragment(source string) (string, string, error) {
	base, frag, _ := strings.Cut(source, "#")
	frag = strings.ToLower(strings.TrimSpace(frag))
	switch frag {
	case "", "domain", "ipcidr", "classical":
	default:
		return "", "", fmt.Errorf("rule-set URL fragment must be #domain, #ipcidr, or #classical")
	}
	return base, frag, nil
}

// behaviorForFilename derives a behaviour hint from a file/URL name,
// mirroring the original's filename heuristics.
func behaviorForFilename(name string, mrs bool) string {
	lower := strings.ToLower(name)
	if mrs {
		if strings.Contains(lower, "geoip") || strings.Contains(lower, "ipcidr") || strings.Contains(lower, "ip-set") {
			return "ipcidr"
		}
		return "domain"
	}
	if strings.Contains(lower, "domain-set") || strings.Contains(lower, "domain_set") || strings.Contains(lower, "geosite") {
		return "domain"
	}
	if strings.Contains(lower, "ipcidr") || strings.Contains(lower, "ip-set") || strings.Contains(lower, "geoip") {
		return "ipcidr"
	}
	return "classical"
}

// remoteCachePath is the deterministic on-disk cache file for a
// remote rule-set URL (sha256 of the URL + the source suffix), so a
// failed fetch can fall back to the last good bytes. Fetch failures
// must not take the rules down with them: Fetcher.FetchChanged has
// the same stale-on-failure semantics, and loadRemote mirrors it.
func remoteCachePath(cacheDir, base string) string {
	suffix := ".list"
	lower := strings.ToLower(base)
	if i := strings.IndexByte(lower, '?'); i >= 0 {
		lower = lower[:i]
	}
	if strings.HasSuffix(lower, ".mrs") {
		suffix = ".mrs"
	}
	sum := sha256.Sum256([]byte(base))
	return filepath.Join(cacheDir, "remote-"+hex.EncodeToString(sum[:])+suffix)
}

// publishRemoteCache stores data under its remote cache path
// (atomic tmp+rename, 0600). A publish failure is best-effort:
// the in-memory set is already parsed, the cache is only a
// fallback for the next fetch failure.
func publishRemoteCache(cacheDir, base string, data []byte) {
	if cacheDir == "" {
		return
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return
	}
	path := remoteCachePath(cacheDir, base)
	tmp, err := os.CreateTemp(cacheDir, ".remote-*")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return
	}
	if err := tmp.Close(); err != nil {
		return
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmpName, path)
}

// parseRemoteData parses fetched (or cached) rule-set bytes into a
// Set: .mrs binary, or classical text/yaml. hint is the behaviour
// hint from the URL fragment ("" = derive from the filename).
func parseRemoteData(data []byte, base, hint string) (*Set, error) {
	suffix := strings.ToLower(base)
	if i := strings.IndexByte(suffix, '?'); i >= 0 {
		suffix = suffix[:i]
	}
	if strings.HasSuffix(suffix, ".mrs") {
		behavior := hint
		if behavior == "" {
			behavior = behaviorForFilename(suffix, true)
		}
		if behavior == "classical" {
			return nil, fmt.Errorf("mihomo .mrs providers support domain or ipcidr behavior, not classical")
		}
		m, err := ParseMRS(data)
		if err != nil {
			return nil, err
		}
		m.Set.Source = base
		return m.Set, nil
	}
	payload := ParseClassical(string(data))
	if len(payload) == 0 {
		return nil, fmt.Errorf("remote rule-set produced no supported rules: %s", base)
	}
	set := SetFromPayload(payload)
	set.Source = base
	// Keep the declared behaviour for the provider metadata; the
	// Set's own behaviour already follows its content.
	if hint == "" {
		hint = behaviorForFilename(suffix, false)
	}
	_ = hint
	return set, nil
}

func loadRemote(ctx context.Context, client *http.Client, base, hint, cacheDir string) (*Set, error) {
	// Stale-on-failure: a fetch that fails (or returns a bad
	// status / unparseable body) falls back to the last cached
	// bytes when they exist, instead of failing the whole
	// compile. A set with no cache at all still errors — there
	// is nothing to fall back to.
	loadCached := func() (*Set, error) {
		if cacheDir == "" {
			return nil, fmt.Errorf("no rule-set cache configured")
		}
		data, err := os.ReadFile(remoteCachePath(cacheDir, base))
		if err != nil {
			return nil, err
		}
		set, err := parseRemoteData(data, base, hint)
		if err != nil {
			return nil, err
		}
		set.CachedPath = remoteCachePath(cacheDir, base)
		return set, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		if set, cerr := loadCached(); cerr == nil {
			return set, nil
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if set, cerr := loadCached(); cerr == nil {
			return set, nil
		}
		return nil, fmt.Errorf("ruleset HTTP %s", resp.Status)
	}
	data, err := readLimited(resp.Body, 64<<20)
	if err != nil {
		if set, cerr := loadCached(); cerr == nil {
			return set, nil
		}
		return nil, err
	}
	set, err := parseRemoteData(data, base, hint)
	if err != nil {
		if cached, cerr := loadCached(); cerr == nil {
			return cached, nil
		}
		return nil, err
	}
	publishRemoteCache(cacheDir, base, data)
	return set, nil
}

func loadLocal(base, hint, cacheDir string) (*Set, error) {
	if !filepath.IsAbs(base) {
		return nil, fmt.Errorf("local rule-set path must be absolute: %s", base)
	}
	if _, err := os.Stat(base); err != nil {
		return nil, fmt.Errorf("local rule-set not found: %s", base)
	}
	if strings.HasSuffix(strings.ToLower(base), ".mrs") {
		behavior := hint
		if behavior == "" {
			behavior = behaviorForFilename(base, true)
		}
		if behavior == "classical" {
			return nil, fmt.Errorf("mihomo .mrs providers support domain or ipcidr behavior, not classical")
		}
		content, err := os.ReadFile(base)
		if err != nil {
			return nil, err
		}
		cached, err := CacheContent(cacheDir, content, ".mrs")
		if err != nil {
			return nil, err
		}
		m, err := ParseMRS(content)
		if err != nil {
			return nil, err
		}
		m.Set.Source = base
		m.Set.CachedPath = cached
		return m.Set, nil
	}
	text, err := os.ReadFile(base)
	if err != nil {
		return nil, err
	}
	payload := ParseClassical(string(text))
	if len(payload) == 0 {
		return nil, fmt.Errorf("local rule-set produced no supported rules: %s", base)
	}
	content, err := json.MarshalIndent(map[string][]string{"payload": payload}, "", "  ")
	if err != nil {
		return nil, err
	}
	cached, err := CacheContent(cacheDir, content, ".json")
	if err != nil {
		return nil, err
	}
	set := SetFromPayload(payload)
	set.Source = base
	set.CachedPath = cached
	return set, nil
}

// ProviderTag is the rule-provider tag for a rule-set source
// (provider_tag in the original): rs_<sha256(source)[:12]>.
func ProviderTag(source string) string {
	sum := sha256.Sum256([]byte(source))
	return "rs_" + hex.EncodeToString(sum[:])[:12]
}

// GeoipTag is the provider tag for a GEOIP value.
func GeoipTag(name string) string {
	return "geoip_" + sanitizeTag(strings.ToLower(name))
}

var tagRe = regexp.MustCompile(`[^a-z0-9_-]`)

func sanitizeTag(s string) string {
	return tagRe.ReplaceAllString(s, "")
}

// ResolveURL builds the fetch URL for a RULE-SET/GEOSITE/GEOIP value.
// (Used by the rules package when compiling a model.)
func ResolveURL(kind, value string) (string, error) {
	if value == "" {
		return "", fmt.Errorf("empty rule-set value")
	}
	switch strings.ToUpper(kind) {
	case "GEOSITE":
		return GeositeURL(value), nil
	case "GEOIP":
		return GeoipURL(value), nil
	default:
		return value, nil
	}
}
