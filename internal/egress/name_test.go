package egress

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

func TestValidateExitName(t *testing.T) {
	cases := []struct {
		name    string
		wantErr error
	}{
		{"jp1", nil},
		{"a", nil},
		{"a_b-c9", nil},
		{"日本节点", nil},
		{"十六个字符的出口名字一二三四", nil}, // exactly 16 runes
		{"", ErrInvalidExitName},
		{"12345678901234567", ErrInvalidExitName}, // 17 chars
		{"bad name", ErrInvalidExitName},
		{"bad/name", ErrInvalidExitName},
		{"bad.name", ErrInvalidExitName},
		{"bad@name", ErrInvalidExitName},
		{"local", ErrReservedExitName},
		{"smart", ErrReservedExitName},
	}
	for _, tc := range cases {
		err := ValidateExitName(tc.name)
		if tc.wantErr == nil {
			if err != nil {
				t.Errorf("ValidateExitName(%q) = %v, want nil", tc.name, err)
			}
			continue
		}
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("ValidateExitName(%q) = %v, want error wrapping %v", tc.name, err, tc.wantErr)
		}
	}
}

func TestSanitizeExitName(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"HKBN-WTT", "HKBN-WTT"},                  // already valid, case preserved
		{"HKBN WTT", "HKBN-WTT"},                  // space -> "-"
		{"HKBN  WTT!!", "HKBN-WTT"},               // runs collapse, trailing junk trimmed
		{"  node1  ", "node1"},                    // surrounding space trimmed
		{"日本节点", "日本节点"},                          // CJK kept
		{"日本 节点!", "日本-节点"},                       // CJK + space
		{"a/b.c@d", "a-b-c-d"},                    // punctuation -> "-"
		{"abcdefghijklmnopq", "abcdefghijklmnop"}, // capped at 16 runes
		{"---", ""},        // nothing valid remains
		{"   ", ""},        // blank
		{"", ""},           // empty
		{"local", ""},      // reserved -> "" (caller auto-generates)
		{"smart", ""},      // reserved -> ""
		{"LOCAL", "LOCAL"}, // case-sensitive: only lowercase is reserved
	}
	for _, tc := range cases {
		if got := SanitizeExitName(tc.in); got != tc.want {
			t.Errorf("SanitizeExitName(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if got := SanitizeExitName(tc.in); got != "" {
			if err := ValidateExitName(got); err != nil {
				t.Errorf("SanitizeExitName(%q) = %q, which ValidateExitName rejects: %v", tc.in, got, err)
			}
		}
	}
}

func TestInterfaceName(t *testing.T) {
	if got := InterfaceName("jp1"); got != "pgw-jp1" {
		t.Fatalf("short name: got %q", got)
	}
	if got := InterfaceName("abcdefghijk"); got != "pgw-abcdefghijk" {
		t.Fatalf("11-char name: got %q", got)
	}
	// 12 chars / Unicode: sha256(name)[:11], same as exits.sh.
	for _, name := range []string{"abcdefghijkl", "日本节点", "a_very_long_exit_name"} {
		sum := sha256.Sum256([]byte(name))
		want := "pgw-" + hex.EncodeToString(sum[:])[:11]
		if got := InterfaceName(name); got != want {
			t.Fatalf("InterfaceName(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestUDPUntestedTypes(t *testing.T) {
	for _, typ := range []string{"hysteria", "hysteria2", "tuic", "wireguard"} {
		if !IsUDPUntestedType(typ) {
			t.Errorf("%q should be UDP-unprobed", typ)
		}
	}
	for _, typ := range []string{"shadowsocks", "vmess", "socks", "http", "trojan", "vless", "anytls"} {
		if IsUDPUntestedType(typ) {
			t.Errorf("%q should be TCP-probed", typ)
		}
	}
}
