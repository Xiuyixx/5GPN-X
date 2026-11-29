package ruleset

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustIP(s string) netip.Addr { return netip.MustParseAddr(s) }

// fakeRoundTripper serves canned responses for Load tests.
type fakeRoundTripper struct {
	status int
	body   string
}

func (f fakeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp := &http.Response{
		Status:     fmt.Sprintf("%d %s", f.status, http.StatusText(f.status)),
		StatusCode: f.status,
		Header:     make(http.Header),
		Body:       ioNopCloser{strings.NewReader(f.body)},
		Request:    req,
	}
	return resp, nil
}

type ioNopCloser struct{ *strings.Reader }

func (ioNopCloser) Close() error { return nil }

func fakeClient(status int, body string) *http.Client {
	return &http.Client{Transport: fakeRoundTripper{status: status, body: body}}
}

func TestGeositeGeoipURL(t *testing.T) {
	// 5gpn-next form: geosite lists are MetaCubeX text .list
	// files (the same source as the app lists), not .mrs.
	if got := GeositeURL("CN"); got != "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.list" {
		t.Errorf("GeositeURL = %q", got)
	}
	// GEOIP only supports CN (5gpn-next); the set loads from
	// the Loyalsoldier text list, the same source as the
	// builtin geoip:cn set.
	if got := GeoipURL("cn"); got != "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt" {
		t.Errorf("GeoipURL = %q", got)
	}
}

func TestParseClassical(t *testing.T) {
	text := `# comment
; another
! ignore
payload:
- DOMAIN,example.com
HOST-SUFFIX,example.org
HOST-KEYWORD,ads
IP-CIDR,10.0.0.0/8
IP-CIDR6,2001:db8::/32
- "DOMAIN-SUFFIX,quoted.example"
bare.example
*.wild.example
+.plus.example
1.2.3.0/24
full:exact.example
domain:prefixed.example
keyword:track
2001:db8:1::/48
not a domain
DOMAIN,example.com
`
	got := ParseClassical(text)
	want := []string{
		"DOMAIN,example.com",
		"DOMAIN-SUFFIX,example.org",
		"DOMAIN-KEYWORD,ads",
		"IP-CIDR,10.0.0.0/8",
		"IP-CIDR6,2001:db8::/32",
		"DOMAIN-SUFFIX,quoted.example",
		"DOMAIN-SUFFIX,bare.example",
		"DOMAIN-SUFFIX,wild.example",
		"DOMAIN-SUFFIX,plus.example",
		"IP-CIDR,1.2.3.0/24",
		"DOMAIN,exact.example",
		"DOMAIN-SUFFIX,prefixed.example",
		"DOMAIN-KEYWORD,track",
		"IP-CIDR6,2001:db8:1::/48",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestCacheContent(t *testing.T) {
	dir := t.TempDir()
	content := []byte("rule-set bytes")
	path, err := CacheContent(dir, content, ".mrs")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	want := filepath.Join(dir, hex.EncodeToString(sum[:])+".mrs")
	if path != want {
		t.Fatalf("path = %q, want %q", path, want)
	}
	// A second publish reuses and verifies the same entry.
	path2, err := CacheContent(dir, content, ".mrs")
	if err != nil || path2 != path {
		t.Fatalf("second publish = %q, %v", path2, err)
	}
	// Tampering is detected.
	if err := os.WriteFile(path, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CacheContent(dir, content, ".mrs"); err == nil {
		t.Fatal("tampered cache accepted")
	}
}

func TestLoadLocalMRS(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "rulesets")
	data, err := os.ReadFile(filepath.Join("testdata", "private.mrs"))
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "private.mrs")
	if err := os.WriteFile(src, data, 0o644); err != nil {
		t.Fatal(err)
	}
	set, err := Load(context.Background(), src, LoadOptions{CacheDir: cache})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if set.Behavior != BehaviorDomain {
		t.Fatalf("behavior = %v", set.Behavior)
	}
	if !set.MatchDomain("localhost") || set.MatchDomain("google.com") {
		t.Fatal("domain matching wrong")
	}
	if set.CachedPath == "" {
		t.Fatal("CachedPath not set")
	}
	if _, err := os.Stat(set.CachedPath); err != nil {
		t.Fatalf("cached file missing: %v", err)
	}
	// The cached file is the content-addressed name and holds the
	// original bytes.
	sum := sha256.Sum256(data)
	if filepath.Base(set.CachedPath) != hex.EncodeToString(sum[:])+".mrs" {
		t.Fatalf("cached name = %q", filepath.Base(set.CachedPath))
	}
}

func TestLoadLocalClassical(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "rulesets")
	src := filepath.Join(dir, "list.txt")
	if err := os.WriteFile(src, []byte("example.com\n# c\nIP-CIDR,10.0.0.0/8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	set, err := Load(context.Background(), src, LoadOptions{CacheDir: cache})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if set.Behavior != BehaviorClassical {
		t.Fatalf("behavior = %v, want classical (mixed)", set.Behavior)
	}
	if !set.MatchDomain("www.example.com") {
		t.Fatal("www.example.com should match")
	}
	if set.CachedPath == "" || !strings.HasSuffix(set.CachedPath, ".json") {
		t.Fatalf("CachedPath = %q, want a .json cache", set.CachedPath)
	}
	// The cached payload JSON parses back to the same payload.
	data, err := os.ReadFile(set.CachedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "DOMAIN-SUFFIX,example.com") {
		t.Fatalf("cached payload = %s", data)
	}
}

func TestLoadRejectsSRS(t *testing.T) {
	for _, src := range []string{
		"https://example.com/list.srs",
		"/tmp/list.srs",
	} {
		if _, err := Load(context.Background(), src, LoadOptions{CacheDir: t.TempDir()}); err == nil {
			t.Errorf("Load(%q) accepted .srs", src)
		}
	}
}

func TestLoadBadFragment(t *testing.T) {
	if _, err := Load(context.Background(), "https://example.com/list.txt#yaml", LoadOptions{CacheDir: t.TempDir()}); err == nil {
		t.Error("bad fragment accepted")
	}
}

func TestLoadRemoteTextFake(t *testing.T) {
	body := "example.com\nads.example\n"
	client := fakeClient(200, body)
	set, err := Load(context.Background(), "https://example.com/list.txt", LoadOptions{Client: client, CacheDir: t.TempDir()})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !set.MatchDomain("www.example.com") || !set.MatchDomain("ads.example") {
		t.Fatal("remote text matching wrong")
	}
	if set.Source != "https://example.com/list.txt" {
		t.Fatalf("Source = %q", set.Source)
	}
}

func TestLoadRemoteMRSFake(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "geoip-private.mrs"))
	if err != nil {
		t.Fatal(err)
	}
	client := fakeClient(200, string(data))
	set, err := Load(context.Background(), "https://example.com/geoip-private.mrs", LoadOptions{Client: client, CacheDir: t.TempDir()})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if set.Behavior != BehaviorIPCIDR {
		t.Fatalf("behavior = %v", set.Behavior)
	}
	if !set.MatchIP(mustIP("10.1.2.3")) || set.MatchIP(mustIP("8.8.8.8")) {
		t.Fatal("remote mrs matching wrong")
	}
}

func TestLoadRemoteHTTPError(t *testing.T) {
	client := fakeClient(404, "not found")
	if _, err := Load(context.Background(), "https://example.com/list.txt", LoadOptions{Client: client, CacheDir: t.TempDir()}); err == nil {
		t.Fatal("HTTP 404 accepted")
	}
}

func TestLoadLocalMissing(t *testing.T) {
	if _, err := Load(context.Background(), "/nonexistent/list.txt", LoadOptions{CacheDir: t.TempDir()}); err == nil {
		t.Fatal("missing local file accepted")
	}
	if _, err := Load(context.Background(), "relative/list.txt", LoadOptions{CacheDir: t.TempDir()}); err == nil {
		t.Fatal("relative local path accepted")
	}
}

func TestLoadLocalEmptyClassical(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(src, []byte("# nothing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(context.Background(), src, LoadOptions{CacheDir: t.TempDir()}); err == nil {
		t.Fatal("empty classical list accepted")
	}
}

// A remote fetch that fails falls back to the last cached bytes
// (stale-on-failure, the Fetcher.FetchChanged semantics), and a
// fetch with no cache at all still errors.
func TestLoadRemoteStaleFallback(t *testing.T) {
	dir := t.TempDir()
	url := "https://example.com/list.txt"
	good := fakeClient(200, "example.com\nads.example\n")
	if _, err := Load(context.Background(), url, LoadOptions{Client: good, CacheDir: dir}); err != nil {
		t.Fatalf("first Load: %v", err)
	}
	// The host now 500s: the cached bytes must still load.
	bad := fakeClient(500, "boom")
	set, err := Load(context.Background(), url, LoadOptions{Client: bad, CacheDir: dir})
	if err != nil {
		t.Fatalf("stale fallback Load: %v", err)
	}
	if !set.MatchDomain("www.example.com") {
		t.Fatal("stale set does not match example.com")
	}
	// And a network error with no cache is still an error.
	if _, err := Load(context.Background(), "https://example.com/other.txt", LoadOptions{Client: bad, CacheDir: dir}); err == nil {
		t.Fatal("failed fetch with no cache accepted")
	}
}
