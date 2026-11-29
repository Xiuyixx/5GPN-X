package logx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeIPFetcher struct {
	results map[string]string
	errs    map[string]error
	calls   []string
}

func (f *fakeIPFetcher) FetchIP(_ context.Context, url string) (string, error) {
	f.calls = append(f.calls, url)
	if err, ok := f.errs[url]; ok {
		return "", err
	}
	if ip, ok := f.results[url]; ok {
		return ip, nil
	}
	return "", errors.New("no route to host")
}

func TestGetPublicIPFromTriesServicesInOrder(t *testing.T) {
	fetcher := &fakeIPFetcher{
		results: map[string]string{"https://ifconfig.me": "203.0.113.7"},
		errs:    map[string]error{"https://api.ipify.org": errors.New("timeout")},
	}
	var out bytes.Buffer
	ip, err := GetPublicIPFrom(context.Background(),
		[]string{"https://api.ipify.org", "https://ifconfig.me", "https://icanhazip.com"},
		fetcher, nil, New(&out, &out, false))
	if err != nil {
		t.Fatal(err)
	}
	if ip != "203.0.113.7" {
		t.Fatalf("ip = %q", ip)
	}
	if len(fetcher.calls) != 2 || fetcher.calls[0] != "https://api.ipify.org" || fetcher.calls[1] != "https://ifconfig.me" {
		t.Fatalf("calls = %q", fetcher.calls)
	}
	if !strings.Contains(out.String(), "Public IP detected: 203.0.113.7") {
		t.Fatalf("log = %q", out.String())
	}
}

func TestGetPublicIPFromFallsBackToRoute(t *testing.T) {
	fetcher := &fakeIPFetcher{}
	var out bytes.Buffer
	ip, err := GetPublicIPFrom(context.Background(),
		[]string{"https://api.ipify.org"},
		fetcher,
		func() (string, error) { return "198.51.100.9", nil },
		New(&out, &out, false))
	if err != nil || ip != "198.51.100.9" {
		t.Fatalf("ip = %q, err = %v", ip, err)
	}
}

func TestGetPublicIPFromFailsWhenEverythingFails(t *testing.T) {
	fetcher := &fakeIPFetcher{}
	var out, errOut bytes.Buffer
	ip, err := GetPublicIPFrom(context.Background(),
		[]string{"https://api.ipify.org"},
		fetcher,
		func() (string, error) { return "", errors.New("no ip command") },
		New(&out, &errOut, false))
	if err == nil || ip != "" {
		t.Fatalf("ip = %q, err = %v", ip, err)
	}
	if err.Error() != "Failed to detect public IPv4 address. Please set PUBLIC_IP manually." {
		t.Fatalf("err = %q", err)
	}
	if !strings.Contains(errOut.String(), "Failed to detect public IPv4 address") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

func TestParseRouteSrcIP(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"1.1.1.1 via 10.0.0.1 dev eth0 src 192.168.1.5 uid 0\n    cache", "192.168.1.5"},
		{"local 1.1.1.1 dev lo src 127.0.0.1", "127.0.0.1"},
		{"1.1.1.1 via 10.0.0.1 dev eth0", ""},
		{"", ""},
	} {
		if got := ParseRouteSrcIP(tc.in); got != tc.want {
			t.Fatalf("ParseRouteSrcIP(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHTTPIPFetcher(t *testing.T) {
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "203.0.113.7\n")
	}))
	defer good.Close()
	badBody := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "not-an-ip\n")
	}))
	defer badBody.Close()
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer failing.Close()

	f := NewHTTPIPFetcher()
	if ip, err := f.FetchIP(context.Background(), good.URL); err != nil || ip != "203.0.113.7" {
		t.Fatalf("good: ip = %q, err = %v", ip, err)
	}
	if _, err := f.FetchIP(context.Background(), badBody.URL); err == nil {
		t.Fatal("bad body: expected error")
	}
	if _, err := f.FetchIP(context.Background(), failing.URL); err == nil {
		t.Fatal("500: expected error")
	}
}
