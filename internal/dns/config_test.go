package dns

import "testing"

func TestDNSConfigValidation(t *testing.T) {
	cfg := Config{DoTListen: ":853", DNSListen: "127.0.0.1:5353", Upstream: []string{"1.1.1.1:53"}, GatewayIP: "127.0.0.1", CertFile: "cert.pem", KeyFile: "key.pem"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Upstream = []string{"bad"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid upstream accepted")
	}
	// PublicGatewayIP must be a valid IP when set; empty means
	// "follow GatewayIP" and stays valid.
	cfg.Upstream = []string{"1.1.1.1:53"}
	cfg.PublicGatewayIP = "not-an-ip"
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid public gateway IP accepted")
	}
	cfg.PublicGatewayIP = "198.51.100.9"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.PublicGatewayIP = ""
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestNormalizeUpstreams(t *testing.T) {
	got := NormalizeUpstreams([]string{" 1.1.1.1:53", "1.1.1.1:53", "", "8.8.8.8:53"})
	if len(got) != 2 || got[0] != "1.1.1.1:53" {
		t.Fatalf("%v", got)
	}
}

// NormalizeUpstreamIPs ports lib/dns.sh normalize_dns_upstreams:
// bare IP or IP:53 only, scheme URLs and non-53 ports rejected,
// ":53" stripped, duplicates preserved.
func TestNormalizeUpstreamIPs(t *testing.T) {
	cases := []struct {
		in      string
		want    []string
		wantErr bool
	}{
		{"1.1.1.1,8.8.8.8,9.9.9.9", []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}, false},
		{"1.1.1.1:53 8.8.8.8:53", []string{"1.1.1.1", "8.8.8.8"}, false},
		{"2001:db8::1", []string{"2001:db8::1"}, false},
		{"[2001:db8::1]:53", []string{"2001:db8::1"}, false},
		{"1.1.1.1, 1.1.1.1", []string{"1.1.1.1", "1.1.1.1"}, false}, // duplicates preserved, like the shell
		{"", nil, true},
		{"tls://1.1.1.1", nil, true},
		{"1.1.1.1:5353", nil, true},
		{"not-an-ip", nil, true},
		{"1.1.1.1, bogus", nil, true},
	}
	for _, tc := range cases {
		got, err := NormalizeUpstreamIPs(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("NormalizeUpstreamIPs(%q) = %v, want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("NormalizeUpstreamIPs(%q) error: %v", tc.in, err)
		}
		if !equalStrings(got, tc.want) {
			t.Fatalf("NormalizeUpstreamIPs(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
	if _, err := NormalizeDNSList("1.1.1.1 8.8.8.8"); err != nil {
		t.Fatalf("NormalizeDNSList: %v", err)
	}
	if _, err := NormalizeDNSList("1.1.1.1:53"); err == nil {
		t.Fatal("NormalizeDNSList must reject host:port")
	}
}

func TestConfigWithDefaults(t *testing.T) {
	cfg := Config{}.WithDefaults()
	if !equalStrings(cfg.RemoteUpstreams, DefaultRemoteUpstreams) || !equalStrings(cfg.LocalUpstreams, DefaultLocalUpstreams) {
		t.Fatalf("defaults = %+v", cfg)
	}
	if cfg.CacheSize != DefaultCacheSize || cfg.MosdnsDir != DefaultMosdnsDir || cfg.PrivateCIDR != DefaultPrivateCIDR {
		t.Fatalf("defaults = %+v", cfg)
	}
	if cfg.ECSIP != DefaultECSIP {
		t.Fatalf("defaults = %+v", cfg)
	}
}
