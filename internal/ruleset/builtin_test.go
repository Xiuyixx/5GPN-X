package ruleset

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// Small stand-ins for the Loyalsoldier lists: the shapes that matter
// are bare domains, "full:" exact entries, the bare "cn" TLD entry,
// and bare CIDR lines (the geoip text format ParseClassical used to
// drop entirely).
const fixtureDirectList = `baidu.com
qq.com
cn
full:exact.example
dl.google.com
`

const fixtureGeoIPCN = `58.32.0.0/11
122.14.192.0/18
223.5.5.0/24
`

func fixtureServer(t *testing.T, direct, geoip string, status int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		switch {
		case strings.Contains(r.URL.Path, "direct"):
			fmt.Fprint(w, direct)
		case strings.Contains(r.URL.Path, "geoip"):
			fmt.Fprint(w, geoip)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// serveBuiltin answers the two builtin URLs (matched by path
// fragment) so LoadBuiltinSets can run against a fake upstream.
func serveBuiltin(t *testing.T, direct, geoip string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "direct-list.txt"):
			fmt.Fprint(w, direct)
		case strings.HasSuffix(r.URL.Path, "cn.txt"):
			fmt.Fprint(w, geoip)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestFetcherChangedAndStale(t *testing.T) {
	dir := t.TempDir()
	srv := fixtureServer(t, "example.com\n", "10.0.0.0/8\n", http.StatusOK)
	defer srv.Close()
	f := NewFetcher(dir)

	// First fetch: new content.
	path, changed, err := f.FetchChanged(context.Background(), "cn-domain", srv.URL+"/direct")
	if err != nil || !changed {
		t.Fatalf("first FetchChanged = (%q, %v, %v), want changed=true", path, changed, err)
	}
	if got, _ := os.ReadFile(path); string(got) != "example.com\n" {
		t.Fatalf("cached = %q", got)
	}

	// Same content again: unchanged, cache mtime untouched.
	before, _ := os.Stat(path)
	path2, changed, err := f.FetchChanged(context.Background(), "cn-domain", srv.URL+"/direct")
	if err != nil || changed || path2 != path {
		t.Fatalf("second FetchChanged = (%q, %v, %v), want unchanged", path2, changed, err)
	}
	after, _ := os.Stat(path)
	if !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("unchanged content must not touch the cache")
	}

	// Changed content: replaced, changed=true.
	srv2 := fixtureServer(t, "other.example\n", "10.0.0.0/8\n", http.StatusOK)
	defer srv2.Close()
	if _, changed, err := f.FetchChanged(context.Background(), "cn-domain", srv2.URL+"/direct"); err != nil || !changed {
		t.Fatalf("changed FetchChanged = (%v, %v), want changed=true", changed, err)
	}
	if got, _ := os.ReadFile(path); string(got) != "other.example\n" {
		t.Fatalf("cache after change = %q", got)
	}

	// Failed download with a cache: same path, *StaleError, cache bytes intact.
	srv500 := fixtureServer(t, "", "", http.StatusInternalServerError)
	defer srv500.Close()
	path3, changed, err := f.FetchChanged(context.Background(), "cn-domain", srv500.URL+"/direct")
	if path3 != path || changed {
		t.Fatalf("stale FetchChanged = (%q, %v, %v), want cache path, unchanged", path3, changed, err)
	}
	var stale *StaleError
	if !errors.As(err, &stale) {
		t.Fatalf("stale FetchChanged err = %T %v, want *StaleError", err, err)
	}
	if got, _ := os.ReadFile(path); string(got) != "other.example\n" {
		t.Fatalf("cache after failed download = %q, want old bytes kept", got)
	}

	// Failed download with no cache: hard error, no path.
	_, _, err = f.FetchChanged(context.Background(), "geoip:cn", srv500.URL+"/geoip")
	if err == nil || errors.As(err, &stale) {
		t.Fatalf("no-cache failure err = %v, want a hard error", err)
	}

	// Empty body: rejected, cache intact.
	srvEmpty := fixtureServer(t, "", "", http.StatusOK)
	defer srvEmpty.Close()
	if _, _, err := f.FetchChanged(context.Background(), "cn-domain", srvEmpty.URL+"/direct"); err == nil {
		t.Fatal("empty download must fail")
	}
	if got, _ := os.ReadFile(path); string(got) != "other.example\n" {
		t.Fatalf("cache after empty download = %q", got)
	}

	// Statuses recorded the failure (Fails >= 1, LastError set).
	st := f.Statuses()["cn-domain"]
	if st.Fails == 0 || st.LastError == "" {
		t.Fatalf("status after failures = %+v, want Fails>0 and LastError", st)
	}
}

func TestFetcherDue(t *testing.T) {
	now := time.Now()
	if !Due(0, Status{}, now) {
		t.Fatal("never checked must be due")
	}
	if Due(-1, Status{}, now) {
		t.Fatal("negative interval must never be due")
	}
	// Checked 25h ago, succeeded 25h ago: due (interval 24h).
	if !Due(24, Status{LastCheck: now.Add(-25 * time.Hour), LastSuccess: now.Add(-25 * time.Hour)}, now) {
		t.Fatal("past interval must be due")
	}
	// Success 1h ago: not due.
	if Due(24, Status{LastCheck: now.Add(-time.Hour), LastSuccess: now.Add(-time.Hour)}, now) {
		t.Fatal("recent success must not be due")
	}
	// Success 25h ago but checked 10 minutes ago (failed retry
	// inside the hour): not due until an hour passes since check.
	if Due(24, Status{LastCheck: now.Add(-10 * time.Minute), LastSuccess: now.Add(-25 * time.Hour)}, now) {
		t.Fatal("failed retry must wait RetryAfterFailure")
	}
}

func TestLoadBuiltinSets(t *testing.T) {
	dir := t.TempDir()
	srv := serveBuiltin(t, fixtureDirectList, fixtureGeoIPCN)
	defer srv.Close()
	fake := []BuiltinSet{
		{Name: BuiltinCNDomainName, URL: srv.URL + "/direct-list.txt", Behavior: "domain", IntervalHours: 24},
		{Name: BuiltinGeoIPCNName, URL: srv.URL + "/cn.txt", Behavior: "ipcidr", IntervalHours: 24},
	}
	f := NewFetcher(dir)

	// No cache yet: both failed, nothing armed.
	cached := LoadBuiltinSetsCachedFrom(f, fake)
	if cached.Ready() || len(cached.Failed) != 2 {
		t.Fatalf("empty cache load = ready=%v failed=%v, want both failed", cached.Ready(), cached.Failed)
	}

	// First network load: both changed, both ready.
	loaded := LoadBuiltinSetsFrom(context.Background(), f, fake)
	if !loaded.Ready() || len(loaded.Changed) != 2 {
		t.Fatalf("first load = ready=%v changed=%v failed=%v", loaded.Ready(), loaded.Changed, loaded.Failed)
	}
	// cn-domain: baidu.com, qq.com, cn, full:exact.example,
	// dl.google.com = 5 entries; the bare "cn" entry makes every
	// .cn domain match.
	if n := loaded.CNDomainCount(); n != 5 {
		t.Fatalf("cn-domain count = %d, want 5", n)
	}
	if n := loaded.GeoIPCNCount(); n != 3 {
		t.Fatalf("geoip:cn count = %d, want 3", n)
	}
	cn := loaded.Sets[BuiltinCNDomainName]
	if !cn.MatchDomain("qualcomm.cn") || !cn.MatchDomain("www.qualcomm.cn") || !cn.MatchDomain("baidu.com") {
		t.Fatal("cn-domain must match .cn domains via the bare cn entry")
	}
	if !cn.MatchDomain("exact.example") || cn.MatchDomain("sub.exact.example") {
		t.Fatal("full: entries must match exactly, not as suffixes")
	}
	if cn.MatchDomain("google.com") {
		t.Fatal("cn-domain must not match foreign domains")
	}
	geo := loaded.Sets[BuiltinGeoIPCNName]
	if !geo.MatchIP(netip.MustParseAddr("58.60.9.47")) || !geo.MatchIP(netip.MustParseAddr("122.14.229.52")) {
		t.Fatal("geoip:cn must contain the qpic.cn / bytecdn.cn addresses")
	}
	if geo.MatchIP(netip.MustParseAddr("129.46.98.196")) {
		t.Fatal("geoip:cn must not contain qualcomm.cn's 129.46.98.196 (US-registered)")
	}
	// ... but qualcomm.cn is still direct: the cn-domain "cn"
	// suffix entry covers it, so the GEOIP gap does not matter.
	if !cn.MatchDomain("qualcomm.cn") {
		t.Fatal("qualcomm.cn must be direct via cn-domain")
	}

	// Same content again: no change reported, sets kept.
	again := LoadBuiltinSetsFrom(context.Background(), f, fake)
	if len(again.Changed) != 0 || !again.Ready() {
		t.Fatalf("same-content reload = changed=%v ready=%v", again.Changed, again.Ready())
	}
}

func TestLoadBuiltinSetsStaleKeepsCache(t *testing.T) {
	dir := t.TempDir()
	srv := serveBuiltin(t, fixtureDirectList, fixtureGeoIPCN)
	defer srv.Close()
	fake := []BuiltinSet{
		{Name: BuiltinCNDomainName, URL: srv.URL + "/direct-list.txt", Behavior: "domain", IntervalHours: 24},
		{Name: BuiltinGeoIPCNName, URL: srv.URL + "/cn.txt", Behavior: "ipcidr", IntervalHours: 24},
	}
	f := NewFetcher(dir)
	if loaded := LoadBuiltinSetsFrom(context.Background(), f, fake); !loaded.Ready() {
		t.Fatalf("seed load not ready: %v", loaded.Failed)
	}
	// The upstream goes down: the refresh reports Stale for both
	// sets and the cached sets stay usable — nothing is cleared
	// and nothing falls back to an empty set.
	srv500 := fixtureServer(t, "", "", http.StatusInternalServerError)
	defer srv500.Close()
	down := []BuiltinSet{
		{Name: BuiltinCNDomainName, URL: srv500.URL + "/direct-list.txt", Behavior: "domain", IntervalHours: 24},
		{Name: BuiltinGeoIPCNName, URL: srv500.URL + "/cn.txt", Behavior: "ipcidr", IntervalHours: 24},
	}
	loaded := LoadBuiltinSetsFrom(context.Background(), f, down)
	if !loaded.Ready() {
		t.Fatalf("stale load not ready: failed=%v stale=%v", loaded.Failed, loaded.Stale)
	}
	if len(loaded.Stale) != 2 {
		t.Fatalf("stale = %v, want both sets stale", loaded.Stale)
	}
	if loaded.CNDomainCount() != 5 || loaded.GeoIPCNCount() != 3 {
		t.Fatalf("stale load counts = %d/%d, want 5/3", loaded.CNDomainCount(), loaded.GeoIPCNCount())
	}
	if !loaded.Sets[BuiltinCNDomainName].MatchDomain("baidu.com") {
		t.Fatal("stale cn-domain must stay usable")
	}
}
