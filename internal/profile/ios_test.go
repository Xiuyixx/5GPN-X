package profile

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestIOSDoTProfile(t *testing.T) {
	data, err := IOSDoT("dns.example.com", "1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"DNSProtocol", "TLS", "dns.example.com", "1.2.3.4", "Cellular", "WiFi"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q", want)
		}
	}
	var v any
	if err := xml.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
}

// TestIOSDoTProfileFields pins the user-visible profile fields to the
// original generate_ios_profile output: display name "5GPN-X", the two
// payload identifiers, the managed-DNS payload type, and two distinct
// UUIDs (one per payload).
func TestIOSDoTProfileFields(t *testing.T) {
	data, err := IOSDoT("dns.example.com", "1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"<string>5GPN-X</string>",
		"<string>com.5gpn.dns.example.com</string>",
		"<string>com.5gpn.dns.example.com.dnssettings</string>",
		"<string>com.apple.dnsSettings.managed</string>",
		"<string>Configuration</string>",
		"<string>5GPN-X</string>", // PayloadOrganization
		"仅在蜂窝网络启用加密 DNS（DoT），连接 Wi-Fi 时自动停用。",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q", want)
		}
	}
	if n := strings.Count(text, "<key>PayloadUUID</key>"); n != 2 {
		t.Fatalf("PayloadUUID count = %d, want 2", n)
	}
	// The two UUIDs must differ (inner vs outer payload).
	uuids := []string{}
	for _, line := range strings.Split(text, "\n") {
		if i := strings.Index(line, "<key>PayloadUUID</key>"); i >= 0 {
			rest := line[i:]
			s := strings.Index(rest, "<string>")
			e := strings.Index(rest, "</string>")
			if s >= 0 && e > s {
				uuids = append(uuids, rest[s+len("<string>"):e])
			}
		}
	}
	if len(uuids) != 2 || uuids[0] == uuids[1] {
		t.Fatalf("UUIDs = %q, want two distinct values", uuids)
	}
}

// TestIOSDoTUUIDDeterministic pins the 1.3.0 UUID change: the two
// PayloadUUIDs are derived deterministically from the gateway hostname,
// so regenerating the profile for the same gateway yields byte-identical
// output. A hostname change yields different UUIDs (a different
// gateway identity); a public-IP change alone does not.
func TestIOSDoTUUIDDeterministic(t *testing.T) {
	a, err := IOSDoT("dns.example.com", "1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	b, err := IOSDoT("dns.example.com", "1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatal("regenerating the profile for the same gateway changed the output (UUIDs must be stable)")
	}
	// Same hostname, different public IP: UUIDs must not move.
	c, err := IOSDoT("dns.example.com", "5.6.7.8")
	if err != nil {
		t.Fatal(err)
	}
	if uuids(string(a)) != uuids(string(c)) {
		t.Fatalf("public-IP change moved the UUIDs: %q vs %q", uuids(string(a)), uuids(string(c)))
	}
	// Different hostname: different UUIDs.
	d, err := IOSDoT("other.example.com", "1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	if uuids(string(a)) == uuids(string(d)) {
		t.Fatal("different hostnames must yield different UUIDs")
	}
	// Pinned literals: guard against silent drift in deriveUUID.
	// inner = deriveUUID("dns-payload:dns.example.com"),
	// outer = deriveUUID("dns-profile:dns.example.com").
	if got := uuids(string(a)); got != "0E75EF03-AA42-4A0E-AB84-4D660FE51C9B,C9F71F9E-C64F-44AE-9847-0CC94738070C" {
		t.Fatalf("dns.example.com UUIDs = %q", got)
	}
}

// uuids extracts the two PayloadUUID values (inner DNS payload first,
// outer Configuration payload second) from a rendered profile.
func uuids(text string) string {
	found := []string{}
	for _, line := range strings.Split(text, "\n") {
		if i := strings.Index(line, "<key>PayloadUUID</key>"); i >= 0 {
			rest := line[i:]
			s := strings.Index(rest, "<string>")
			e := strings.Index(rest, "</string>")
			if s >= 0 && e > s {
				found = append(found, rest[s+len("<string>"):e])
			}
		}
	}
	return strings.Join(found, ",")
}

// TestDeriveUUIDShape pins the deriveUUID output format: uppercase
// 8-4-4-4-12 hex, version nibble 4, variant nibble 8/9/A/B.
func TestDeriveUUIDShape(t *testing.T) {
	for _, seed := range []string{"dns-profile:dns.example.com", "dns-payload:dns.example.com", "dns-profile:x"} {
		u := deriveUUID(seed)
		if len(u) != 36 || u[8] != '-' || u[13] != '-' || u[18] != '-' || u[23] != '-' {
			t.Fatalf("deriveUUID(%q) = %q, bad shape", seed, u)
		}
		if u[14] != '4' {
			t.Fatalf("deriveUUID(%q) = %q, version nibble must be 4", seed, u)
		}
		if !strings.ContainsRune("89AB", rune(u[19])) {
			t.Fatalf("deriveUUID(%q) = %q, variant nibble must be 8/9/A/B", seed, u)
		}
		for i, c := range u {
			if i == 8 || i == 13 || i == 18 || i == 23 {
				continue
			}
			if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F') {
				t.Fatalf("deriveUUID(%q) = %q, non-uppercase-hex at %d", seed, u, i)
			}
		}
	}
	if deriveUUID("dns-profile:dns.example.com") == deriveUUID("dns-payload:dns.example.com") {
		t.Fatal("profile and payload seeds must yield distinct UUIDs")
	}
}

func TestIOSDoTEmptyInputs(t *testing.T) {
	for _, tc := range []struct{ domain, ip string }{
		{"", "1.2.3.4"},
		{"dns.example.com", ""},
		{"", ""},
	} {
		if _, err := IOSDoT(tc.domain, tc.ip); err == nil {
			t.Fatalf("IOSDoT(%q, %q) = nil error, want error", tc.domain, tc.ip)
		}
	}
}
