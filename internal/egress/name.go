// Package egress: exit naming and interface naming.
//
// The rules mirror lib/exits.sh (read, never executed):
//   - "local" (direct) and "smart" are reserved names; add_exit /
//     rename_exit reject them for both old and new names, and
//     del_exit refuses to remove "local". "smart" stays reserved
//     even though the smart mode is gone, so no exit can ever be
//     confused with the removed mode.
//   - Any other name is 1-16 characters of letters, digits, "_" / "-"
//     or Chinese characters (exits.sh validates with Python
//     ^[\w\-\u4e00-\u9fff]{1,16}$; \w in Unicode already covers the
//     CJK range, so the Go check below spells out the same set as
//     "letters, digits, _/-", which includes CJK letters via
//     unicode.IsLetter. One deliberate narrowing: Python \w also
//     accepts combining marks and similar word characters, which the
//     task spec ("字母数字/_/-/中文") excludes; those are rejected
//     here.)
//   - exit_iface: names matching ^[A-Za-z0-9_-]{1,11}$ get
//     "pgw-<name>"; anything else gets "pgw-<sha256(name)[:11]>"
//     (hex of the UTF-8 bytes, same as `sha256sum` of the name).
package egress

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

const (
	// Local is the reserved name for direct egress from the server.
	Local = "local"
	// Smart is the reserved name of the removed smart mode. It is
	// not an exit and not a mode anymore; it stays reserved so no
	// exit can be named "smart", and stored "smart" values are
	// migrated to "local" on read.
	Smart = "smart"

	// TypeDirect is the .type value / egress type for direct egress.
	TypeDirect = "direct"
	// TypeWireGuard is the .type value for WireGuard exits.
	TypeWireGuard = "wireguard"
	// TypeRouter is the legacy .type value for the old smart-router
	// exit. No router bridge is created anymore (the single policy
	// engine lives in the gateway); the value only survives so
	// pre-existing .type files still parse, and is a no-op
	// everywhere it is handled.
	TypeRouter = "router"
	// TypeShadowsocks is the .type value for ss:// exits (the mihomo
	// proxy type is "ss"; exits.sh records "shadowsocks").
	TypeShadowsocks = "shadowsocks"
	// TypeSOCKS is the .type value for socks5:// exits (the mihomo
	// proxy type is "socks5"; exits.sh records "socks").
	TypeSOCKS = "socks"
)

// ErrInvalidExitName is returned when a name breaks the 1-16
// characters / letters-digits-underscore-dash-Chinese rule.
var ErrInvalidExitName = errors.New("exit name must be 1-16 letters/digits/Chinese characters/_/-")

// ErrReservedExitName is returned when a name is "local" or "smart".
var ErrReservedExitName = errors.New("exit name is reserved")

// ErrExitExists is returned when an exit with the name already exists.
var ErrExitExists = errors.New("exit already exists")

// ErrExitNotFound is returned when no exit with the name exists.
var ErrExitNotFound = errors.New("unknown exit")

// ErrEngineNotWired is returned by the explicit ExitUp/ExitDown
// operations when no data-plane Engine has been injected yet. The
// engine (sing-box lifecycle, wg-quick, nft/routing) is M13's job;
// see internal/manage.ExitEngine.
var ErrEngineNotWired = errors.New("no exit engine wired (data plane not yet implemented)")

// IsReservedExitName reports whether name is "local" or "smart".
func IsReservedExitName(name string) bool { return name == Local || name == Smart }

// SanitizeExitName turns a free-form name (a pasted node's remark,
// a user-typed name) into a valid internal exit name under the
// ValidateExitName rule: each run of characters outside
// letters/digits/_/-/CJK becomes one "-", leading/trailing "-"/"_"
// are trimmed, and the result is capped at 16 runes. It returns ""
// when nothing valid remains (or the result is reserved): the caller
// auto-generates a name instead of failing the add (5gpn-next
// sanitizeName + node<N> fallback).
//
// Deliberately NOT lowercased, unlike 5gpn-next's sanitizeName:
// 5GPN-X names allow uppercase and CJK (ValidateExitName), and
// "HKBN-WTT" must stay "HKBN-WTT", not become "hkbn-wtt".
func SanitizeExitName(name string) string {
	var b strings.Builder
	lastDash := true // collapse leading invalid runs; trimmed below
	for _, r := range strings.TrimSpace(name) {
		if r == '_' || r == '-' || unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			lastDash = false
			continue
		}
		if !lastDash {
			b.WriteRune('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-_")
	if len([]rune(out)) > 16 {
		out = strings.Trim(string([]rune(out)[:16]), "-_")
	}
	if out == "" || IsReservedExitName(out) {
		return ""
	}
	return out
}

// ValidateExitName checks a candidate exit name against the exits.sh
// rule: reserved names are rejected, anything else must be 1-16
// characters of letters, digits, "_" / "-" or Chinese characters.
func ValidateExitName(name string) error {
	if IsReservedExitName(name) {
		return fmt.Errorf("%w: %q is reserved (smart = rule-based router; local = direct)", ErrReservedExitName, name)
	}
	runes := []rune(name)
	if len(runes) < 1 || len(runes) > 16 {
		return fmt.Errorf("%w: %q", ErrInvalidExitName, name)
	}
	for _, r := range runes {
		if r == '_' || r == '-' || unicode.IsLetter(r) || unicode.IsDigit(r) {
			continue
		}
		return fmt.Errorf("%w: %q", ErrInvalidExitName, name)
	}
	return nil
}

var shortASCIIName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,11}$`)

// InterfaceName reproduces exits.sh exit_iface: short ASCII names map
// to "pgw-<name>", anything else (long, Unicode) maps to
// "pgw-<sha256(name)[:11]>". The TUN device name is derived from the
// exit name this way by both the WireGuard runtime alias and the
// data plane.
func InterfaceName(name string) string {
	if shortASCIIName.MatchString(name) {
		return "pgw-" + name
	}
	sum := sha256.Sum256([]byte(name))
	return "pgw-" + hex.EncodeToString(sum[:])[:11]
}

// ProxyTypes is the set of .type values exits.sh treats as proxy
// (mihomo/sing-box) exits in exit_up / exit_down, including legacy
// values add_exit never produces ("hysteria", "shadowtls") but old
// installs may still carry in a .type file.
var ProxyTypes = map[string]bool{
	"shadowsocks": true,
	"vmess":       true,
	"trojan":      true,
	"vless":       true,
	"hysteria":    true,
	"hysteria2":   true,
	"tuic":        true,
	"anytls":      true,
	"shadowtls":   true,
	"socks":       true,
	"http":        true,
	"router":      true,
}

// IsProxyType reports whether a .type value is a proxy/router exit
// (as opposed to wireguard / direct / empty).
func IsProxyType(typ string) bool { return ProxyTypes[typ] }

// IsUDPUntestedType reports whether exit_probe_state refuses to TCP
// probe the exit: hysteria / hysteria2 / tuic speak QUIC (UDP) and
// wireguard speaks UDP, so a TCP connect says nothing about them and
// the state is UDP_UNTESTED.
func IsUDPUntestedType(typ string) bool {
	switch typ {
	case "hysteria", "hysteria2", "tuic", "wireguard":
		return true
	default:
		return false
	}
}
