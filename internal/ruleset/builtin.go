// Builtin rule sets (P2): the domestic direct fallback (BuiltinPost)
// needs two named sets, "cn-domain" and "geoip:cn". Their sources
// are the Loyalsoldier lists (5gpn-next's defaults), refreshed every
// 24h — replacing the felixonmars chinalist.txt + gfwlist.txt pair
// the old DNS text tables used.
//
// The Fetcher mirrors 5gpn-next's ruleset.Fetcher: downloads go to a
// temp file with a streaming SHA-256, the cache is replaced only when
// the bytes actually changed, and a failed download falls back to the
// old cache with a *StaleError instead of clearing it or falling back
// to an empty set (fail-safe). P5 adds the periodic Due() loop and
// the Bot alerts on top of this; the Fetcher semantics here are the
// ones P5 builds on.
package ruleset

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/apps"
)

// Builtin set names: the exact names policy.Compile registers them
// under (and policy.Engine.DomesticRulesReady checks).
const (
	BuiltinCNDomainName = "cn-domain"
	BuiltinGeoIPCNName  = "geoip:cn"
)

// Builtin set sources (Loyalsoldier, same URLs as 5gpn-next's
// config defaults).
const (
	BuiltinCNDomainURL = "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/direct-list.txt"
	BuiltinGeoIPCNURL  = "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt"
)

// BuiltinRefreshIntervalHours is the refresh interval for the
// builtin sets (24h, same as 5gpn-next).
const BuiltinRefreshIntervalHours = 24

// BuiltinSet is one builtin rule-set source.
type BuiltinSet struct {
	Name          string
	URL           string
	Behavior      string // "domain" (cn-domain) or "ipcidr" (geoip:cn)
	IntervalHours int
}

// DefaultBuiltinSets returns the builtin set sources in load order.
func DefaultBuiltinSets() []BuiltinSet {
	return []BuiltinSet{
		{Name: BuiltinCNDomainName, URL: BuiltinCNDomainURL, Behavior: "domain", IntervalHours: BuiltinRefreshIntervalHours},
		{Name: BuiltinGeoIPCNName, URL: BuiltinGeoIPCNURL, Behavior: "ipcidr", IntervalHours: BuiltinRefreshIntervalHours},
	}
}

// AppListSets returns the community-list sources for the configured
// apps (P2, 5gpn-next loadRuleSets): one "app-<list>" domain set per
// list of every enabled app, downloaded from MetaCubeX
// meta-rules-dat. A list with no cache yet simply has no set to
// load — the engine skips its RULE-SET rule and the app's Core
// domains still apply (upstream: "应用清单可缺失，先用内置核心域名
// 兜底").
func AppListSets(appTargets map[string]string) []BuiltinSet {
	var out []BuiltinSet
	seen := map[string]bool{}
	for _, a := range apps.MatchOrder() {
		if _, ok := appTargets[a.Key]; !ok {
			continue
		}
		for _, list := range a.Lists {
			name := apps.RuleSetName(list)
			if seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, BuiltinSet{Name: name, URL: apps.ListURL(list), Behavior: "domain", IntervalHours: BuiltinRefreshIntervalHours})
		}
	}
	// Apps not in the catalog (unknown keys) have no lists.
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// DefaultBuiltinSetsFor returns the builtin set sources plus the
// app community lists for the configured apps, in load order.
func DefaultBuiltinSetsFor(appTargets map[string]string) []BuiltinSet {
	return append(DefaultBuiltinSets(), AppListSets(appTargets)...)
}

// ---------------------------------------------------------------------------
// Fetcher
// ---------------------------------------------------------------------------

// Fetcher downloads and caches remote rule sets.
//
// Cache policy: a download only replaces the cache when it succeeds;
// a failure falls back to the existing cache, so a network outage
// never takes the split-routing rules down with it (fail-safe).
type Fetcher struct {
	CacheDir string
	Client   *http.Client

	now func() time.Time
}

// NewFetcher builds a Fetcher with a 60s client (5gpn-next's timeout).
func NewFetcher(cacheDir string) *Fetcher {
	return &Fetcher{
		CacheDir: cacheDir,
		Client: &http.Client{
			Timeout: 60 * time.Second,
		},
	}
}

// cachePath returns the cache file for a rule-set name.
func (f *Fetcher) cachePath(name string) string {
	safe := strings.NewReplacer("/", "_", ":", "_", " ", "_").Replace(name)
	return filepath.Join(f.CacheDir, safe+".list")
}

// Cached returns the existing cache path; ok=false when there is no
// non-empty cache. Used at startup: with a cache the gateway starts
// immediately and the refresh happens after.
func (f *Fetcher) Cached(name string) (string, bool) {
	dst := f.cachePath(name)
	if st, err := os.Stat(dst); err == nil && st.Size() > 0 {
		return dst, true
	}
	return "", false
}

// StaleError means the download failed but the old cache is still
// usable. Callers must keep using the cache but treat the check as a
// failure: reporting success on a stale fallback would leave the
// rules pinned at an old version forever, and the consecutive-failure
// alert would never fire.
type StaleError struct{ Err error }

func (e *StaleError) Error() string { return e.Err.Error() + " (using stale cache)" }
func (e *StaleError) Unwrap() error { return e.Err }

// Fetch downloads a rule set into the cache; on a stale fallback it
// returns the cache path with a nil error.
func (f *Fetcher) Fetch(ctx context.Context, name, url string) (string, error) {
	path, _, err := f.FetchChanged(ctx, name, url)
	var stale *StaleError
	if errors.As(err, &stale) {
		return path, nil
	}
	return path, err
}

// FetchChanged downloads a rule set and reports whether its bytes
// actually changed.
//
// The changed semantics matter: the caller decides from it whether
// to hot-reload the policy engine, and a reload builds a whole new
// engine (110k cn-domain entries) while the old one is still alive.
// Only a real byte change returns changed=true; a network failure
// falling back to cache, identical content, or a cache-only lookup
// all return changed=false.
//
// A failed download with a cache returns the cache path and a
// *StaleError. Every check with a URL is recorded in the status
// file for the status page and the failure alert.
func (f *Fetcher) FetchChanged(ctx context.Context, name, url string) (path string, changed bool, err error) {
	dst := f.cachePath(name)
	if url == "" {
		if _, err := os.Stat(dst); err == nil {
			return dst, false, nil
		}
		return "", false, fmt.Errorf("rule set %s has no URL and no cache", name)
	}
	defer func() { f.record(name, err) }()

	if err := os.MkdirAll(f.CacheDir, 0o755); err != nil {
		return "", false, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", false, err
	}
	req.Header.Set("User-Agent", "5gpn-x/1.3")

	resp, err := f.Client.Do(req)
	if err != nil {
		err = fmt.Errorf("download %s failed: %w", name, err)
		if _, statErr := os.Stat(dst); statErr == nil {
			return dst, false, &StaleError{err} // fail-safe: keep cache, unchanged
		}
		return "", false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("download %s returned HTTP %d", name, resp.StatusCode)
		if _, statErr := os.Stat(dst); statErr == nil {
			return dst, false, &StaleError{err}
		}
		return "", false, err
	}

	// Use a unique temp file (not a fixed "<dst>.tmp" name): two
	// concurrent fetches of the same set used to write the same
	// temp file, and a stale .tmp from a crashed fetch could be
	// renamed over a good cache.
	tmpFile, err := os.CreateTemp(f.CacheDir, ".ruleset-*.tmp")
	if err != nil {
		return "", false, err
	}
	tmp := tmpFile.Name()
	out := tmpFile
	defer os.Remove(tmp)
	// Hash while writing, so no second full read is needed to compare.
	sum := sha256.New()
	// Cap one rule set so a bad source cannot fill the disk.
	n, err := io.Copy(io.MultiWriter(out, sum), io.LimitReader(resp.Body, 64<<20))
	out.Close()
	if err != nil {
		os.Remove(tmp)
		return "", false, err
	}
	if n == 64<<20 {
		// LimitReader returns nil error at the limit, so a
		// response over 64MB used to be silently truncated to
		// exactly 64MB and published as if complete. Probe for
		// one more byte: anything but EOF means the body is
		// longer than the cap.
		extra := make([]byte, 1)
		if m, rerr := resp.Body.Read(extra); rerr != io.EOF || m > 0 {
			os.Remove(tmp)
			return "", false, fmt.Errorf("rule set %s exceeds 64MiB", name)
		}
	}
	if n == 0 {
		os.Remove(tmp)
		return "", false, fmt.Errorf("rule set %s is empty", name)
	}

	// Content matches the existing cache: drop the temp file, leave
	// the cache (and its mtime) alone, and do not trigger a reload.
	if old, err := fileSHA256(dst); err == nil && bytes.Equal(old, sum.Sum(nil)) {
		os.Remove(tmp)
		return dst, false, nil
	}

	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return "", false, err
	}
	return dst, true, nil
}

func fileSHA256(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// Status is one rule set's most recent check result.
type Status struct {
	LastCheck   time.Time `json:"last_check"`
	LastSuccess time.Time `json:"last_success,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	Fails       int       `json:"fails,omitempty"` // consecutive failures
}

const statusFile = "status.json"

// statusMu guards the shared status file across Fetcher instances.
var statusMu sync.Mutex

// Statuses returns all recorded check states; never-checked sets are absent.
func (f *Fetcher) Statuses() map[string]Status {
	statusMu.Lock()
	defer statusMu.Unlock()
	return f.readStatus()
}

// CacheInfo returns the cache file's last-modification time (i.e.
// when its content last changed).
func (f *Fetcher) CacheInfo(name string) (time.Time, bool) {
	st, ok := f.CacheFileInfo(name)
	if !ok {
		return time.Time{}, false
	}
	return st.ModTime(), true
}

// CacheFileInfo returns metadata for a non-empty cache file without reading its contents.
func (f *Fetcher) CacheFileInfo(name string) (os.FileInfo, bool) {
	st, err := os.Stat(f.cachePath(name))
	if err != nil || st.Size() == 0 {
		return nil, false
	}
	return st, true
}

func (f *Fetcher) readStatus() map[string]Status {
	m := map[string]Status{}
	b, err := os.ReadFile(filepath.Join(f.CacheDir, statusFile))
	if err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func (f *Fetcher) record(name string, err error) {
	statusMu.Lock()
	defer statusMu.Unlock()
	m := f.readStatus()
	st := m[name]
	now := time.Now()
	if f.now != nil {
		now = f.now()
	}
	st.LastCheck = now
	if err == nil {
		st.LastSuccess, st.LastError, st.Fails = now, "", 0
	} else {
		st.LastError, st.Fails = err.Error(), st.Fails+1
	}
	m[name] = st
	b, jerr := json.MarshalIndent(m, "", "  ")
	if jerr != nil {
		return
	}
	path := filepath.Join(f.CacheDir, statusFile)
	if os.MkdirAll(f.CacheDir, 0o755) != nil || os.WriteFile(path+".tmp", b, 0o644) != nil {
		return
	}
	_ = os.Rename(path+".tmp", path)
}

// RetryAfterFailure is the shortest gap before retrying after a failure.
const RetryAfterFailure = time.Hour

// Due reports whether a rule set is due for a network check.
// intervalHours 0 means 24h, negative means never auto-update. After
// a failure the set is retried after RetryAfterFailure instead of
// waiting out the full interval.
func Due(intervalHours int, st Status, now time.Time) bool {
	if intervalHours < 0 {
		return false
	}
	if intervalHours == 0 {
		intervalHours = 24
	}
	if st.LastCheck.IsZero() {
		return true
	}
	return now.Sub(st.LastSuccess) >= time.Duration(intervalHours)*time.Hour &&
		now.Sub(st.LastCheck) >= RetryAfterFailure
}

// ---------------------------------------------------------------------------
// Builtin loading
// ---------------------------------------------------------------------------

// BuiltinLoad is the result of loading the builtin sets: the sets
// that are usable, which ones changed on this refresh, which fell
// back to a stale cache, and which have no usable data at all.
// Sets is always non-nil (even when empty) so the caller can arm
// the engine safety valve by passing it to SetBuiltinSets.
type BuiltinLoad struct {
	Sets    map[string]*Set
	Changed []string
	Stale   map[string]error
	Failed  map[string]error
}

// CNDomainCount returns the loaded cn-domain entry count (0 when unloaded).
func (l *BuiltinLoad) CNDomainCount() int {
	if l == nil || l.Sets == nil {
		return 0
	}
	if s := l.Sets[BuiltinCNDomainName]; s != nil {
		return s.DomainCount()
	}
	return 0
}

// GeoIPCNCount returns the loaded geoip:cn prefix count (0 when unloaded).
func (l *BuiltinLoad) GeoIPCNCount() int {
	if l == nil || l.Sets == nil {
		return 0
	}
	if s := l.Sets[BuiltinGeoIPCNName]; s != nil {
		return len(s.Prefixes())
	}
	return 0
}

// Ready reports whether both builtin sets are loaded and non-empty —
// the same condition as policy.Engine.DomesticRulesReady.
func (l *BuiltinLoad) Ready() bool {
	return l != nil && l.CNDomainCount() > 0 && l.GeoIPCNCount() > 0
}

// parseBuiltinFile parses one cached builtin list into a Set; nil
// when the file is missing, unreadable, or parses to no entries
// (an empty set must never arm the domestic fallback).
func parseBuiltinFile(path, source string) *Set {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	payload := ParseClassical(string(data))
	if len(payload) == 0 {
		return nil
	}
	s := SetFromPayload(payload)
	s.Source = source
	return s
}

// LoadBuiltinSetsCached loads the builtin sets from the cache only
// (no network): the fast startup path. Sets that are missing or
// unparseable land in Failed.
func LoadBuiltinSetsCached(f *Fetcher) *BuiltinLoad {
	return LoadBuiltinSetsCachedFrom(f, DefaultBuiltinSets())
}

// LoadBuiltinSetsCachedFrom is LoadBuiltinSetsCached for an explicit
// set list (tests point it at fake URLs).
func LoadBuiltinSetsCachedFrom(f *Fetcher, sets []BuiltinSet) *BuiltinLoad {
	load := &BuiltinLoad{
		Sets:   map[string]*Set{},
		Stale:  map[string]error{},
		Failed: map[string]error{},
	}
	for _, bs := range sets {
		path, ok := f.Cached(bs.Name)
		if !ok {
			load.Failed[bs.Name] = fmt.Errorf("rule set %s has no cache yet", bs.Name)
			continue
		}
		if s := parseBuiltinFile(path, bs.URL); s != nil {
			load.Sets[bs.Name] = s
		} else {
			load.Failed[bs.Name] = fmt.Errorf("rule set %s cache is empty or unparseable: %s", bs.Name, path)
		}
	}
	return load
}

// LoadBuiltinSets loads the builtin sets from the cache, then tries
// one network refresh per set and re-parses only when the bytes
// changed. A failed refresh keeps the cached parse and records the
// set in Stale (download failed, old cache in use) or Failed (no
// usable data at all). It never clears a good cache and never falls
// back to an empty set.
func LoadBuiltinSets(ctx context.Context, f *Fetcher) *BuiltinLoad {
	return LoadBuiltinSetsFrom(ctx, f, DefaultBuiltinSets())
}

// LoadBuiltinSetsFrom is LoadBuiltinSets for an explicit set list
// (tests point it at fake URLs).
func LoadBuiltinSetsFrom(ctx context.Context, f *Fetcher, sets []BuiltinSet) *BuiltinLoad {
	load := LoadBuiltinSetsCachedFrom(f, sets)
	for _, bs := range sets {
		path, changed, err := f.FetchChanged(ctx, bs.Name, bs.URL)
		if err == nil {
			if !changed {
				continue
			}
			if s := parseBuiltinFile(path, bs.URL); s != nil {
				load.Sets[bs.Name] = s
				delete(load.Failed, bs.Name)
				load.Changed = append(load.Changed, bs.Name)
			} else {
				// New bytes, unparseable: keep the old parse (if
				// any) and report the failure instead of
				// publishing an empty set.
				if _, ok := load.Sets[bs.Name]; !ok {
					load.Failed[bs.Name] = fmt.Errorf("rule set %s downloaded but unparseable", bs.Name)
				}
			}
			continue
		}
		var stale *StaleError
		if errors.As(err, &stale) {
			load.Stale[bs.Name] = err
			continue
		}
		if _, ok := load.Sets[bs.Name]; !ok {
			load.Failed[bs.Name] = err
		}
	}
	return load
}
