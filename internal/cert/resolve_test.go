package cert

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// fakeResolver returns preset IPs without touching the network.
type fakeResolver struct {
	ips []net.IP
	err error
}

func (f fakeResolver) ResolveA(ctx context.Context, domain string) ([]net.IP, error) {
	return f.ips, f.err
}

func TestResolveDomainARecords(t *testing.T) {
	ctx := context.Background()
	r := fakeResolver{ips: []net.IP{
		net.ParseIP("1.1.1.1"),
		net.ParseIP("1.1.1.1"),     // duplicate, dropped
		net.ParseIP("2001:db8::1"), // IPv6, dropped
		net.ParseIP("8.8.8.8"),
	}}
	got, err := ResolveDomainARecords(ctx, "dns.example.com", r)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1.1.1.1", "8.8.8.8"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ResolveDomainARecords = %v, want %v", got, want)
	}
	if got, _ := ResolveDomainARecords(ctx, "", r); got != nil {
		t.Errorf("empty domain = %v, want nil", got)
	}
}

func TestDomainResolvesToPublicIP(t *testing.T) {
	ctx := context.Background()
	r := fakeResolver{ips: []net.IP{net.ParseIP("203.0.113.7"), net.ParseIP("198.51.100.1")}}
	if !DomainResolvesToPublicIP(ctx, "dns.example.com", "203.0.113.7", r) {
		t.Error("expected match on second record")
	}
	if DomainResolvesToPublicIP(ctx, "dns.example.com", "192.0.2.1", r) {
		t.Error("unexpected match")
	}
	if DomainResolvesToPublicIP(ctx, "", "203.0.113.7", r) {
		t.Error("empty domain must not match")
	}
	if DomainResolvesToPublicIP(ctx, "dns.example.com", "", r) {
		t.Error("empty expected IP must not match")
	}
}

func TestDiagnostics(t *testing.T) {
	ctx := context.Background()
	m, exec, _, _, _ := testManager(t)
	m.Resolver = fakeResolver{ips: []net.IP{net.ParseIP("203.0.113.7"), net.ParseIP("198.51.100.1")}}
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "ss" {
			return "LISTEN   0        4096         0.0.0.0:80        0.0.0.0:*   users:((\"sniproxy\",pid=1,fd=3))\n", nil
		}
		return "", nil
	}

	want := "诊断: domain=dns.example.com\n" +
		"诊断: public_ip=203.0.113.7\n" +
		"诊断: resolved=203.0.113.7,198.51.100.1\n" +
		"诊断: certbot=/usr/bin/certbot\n" +
		"诊断: tcp80_listen=LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* users:((\"sniproxy\",pid=1,fd=3))"
	if got := m.Diagnostics(ctx); got != want {
		t.Errorf("Diagnostics =\n%s\nwant:\n%s", got, want)
	}
}

func TestDiagnosticsWithoutSS(t *testing.T) {
	ctx := context.Background()
	m, exec, _, _, _ := testManager(t)
	delete(exec.lookPaths, "ss")
	m.Resolver = fakeResolver{ips: nil}
	got := m.Diagnostics(ctx)
	if strings.Contains(got, "tcp80_listen") {
		t.Errorf("ss line should be omitted when ss is missing: %q", got)
	}
	if !strings.Contains(got, "诊断: resolved=无") {
		t.Errorf("empty resolved should print 无: %q", got)
	}
	if !strings.Contains(got, "诊断: certbot=/usr/bin/certbot") {
		t.Errorf("certbot line missing: %q", got)
	}
}

func TestDiagnosticsCertbotMissing(t *testing.T) {
	ctx := context.Background()
	m, exec, _, _, _ := testManager(t)
	delete(exec.lookPaths, "certbot")
	m.Resolver = fakeResolver{ips: []net.IP{net.ParseIP("203.0.113.7")}}
	if got := m.Diagnostics(ctx); !strings.Contains(got, "诊断: certbot=missing") {
		t.Errorf("expected certbot=missing: %q", got)
	}
}

func TestDetectPublicIPViaService(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("198.51.100.9\n"))
	}))
	defer srv.Close()
	old := publicIPServices
	publicIPServices = []string{srv.URL}
	defer func() { publicIPServices = old }()

	m, _, _, _, _ := testManager(t)
	got, err := m.detectPublicIP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got != "198.51.100.9" {
		t.Errorf("detectPublicIP = %q, want 198.51.100.9", got)
	}
}

func TestDetectPublicIPViaIPRouteFallback(t *testing.T) {
	ctx := context.Background()
	old := publicIPServices
	publicIPServices = []string{"http://127.0.0.1:1/"} // unreachable
	defer func() { publicIPServices = old }()

	m, exec, _, _, _ := testManager(t)
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "ip" {
			return "1.1.1.1 via 10.0.0.1 dev eth0 src 203.0.113.7 uid 0\n", nil
		}
		return "", nil
	}
	got, err := m.detectPublicIP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got != "203.0.113.7" {
		t.Errorf("detectPublicIP = %q, want 203.0.113.7", got)
	}
}
