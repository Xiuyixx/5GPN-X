// Package outbounds maps a parsed proxy node (internal/node.Parsed) or a
// WireGuard exit (internal/migrate.WireGuardExit) to the sing-box 1.14.7
// outbound / endpoint JSON objects described in DATAPLANE_SPIKE.md §2.
// Per-exit bridge configurations are rendered from these objects by
// internal/dataplane/bridge; this package only does the mapping.
//
// Route (M13, decided 2026-11-28; see NEXT_ALIGNMENT.md §1.6, path
// (ii)): Go does the TCP/QUIC takeover itself (peek SNI/Host, redial
// by domain) and sing-box is only a SOCKS5 protocol bridge — one
// sing-box process per exit, with a SOCKS inbound on loopback and
// that exit's outbound. No TUN inbound, no sniff rule, no route
// rules; DNS keeps synthesising the gateway IP. The protocol mapping
// itself is unchanged from the spike (the outbound JSON this package
// emits is the same as under the old TUN plan).
//
// The mapping table in the spike was verified against the sing-box
// 1.14.7 source (option/*OutboundOptions) and with `sing-box check`;
// the golden tests in internal/dataplane/bridge/bridge_test.go
// reproduce those check-passed values field by field, and that
// package's TestSingBoxCheck runs `sing-box check` over the
// generated bridge configurations when a 1.14.7 binary is available
// (see the test for where it looks).
//
// Decisions recorded here (spike §8 leftovers):
//   - Hysteria2 obfs=gecko is an ERROR, not silently ignored: a gecko
//     obfs needs min/max_packet_size, which a share URI cannot express,
//     so emitting a salamander-shaped (or bare) obfs would silently
//     change what the server expects. See hysteria2Obfs.
//   - quic / httpupgrade transports are recorded, not mapped: the
//     parser (internal/node, mirroring lib/mihomo-exit-config.py)
//     drops their parameters, so there is nothing faithful to emit.
//     FromParsed returns a warning and omits "transport" instead of
//     inventing parameters. See transport().
//   - socks5h remote DNS has no sing-box outbound equivalent: the
//     outbound is emitted as a plain socks5 outbound (version "5")
//     and FromParsed returns a warning describing the downgrade.
//     Name resolution stays with the Go DNS / route layer. See
//     spike §2 (socks row) and §8 item 4.
//   - "block" is emitted as the block outbound. Whether mihomo REJECT
//     (TCP RST) maps to the block outbound or to a rule action
//     "reject" is still open (spike §8 item 3) and belongs to the
//     route layer, not to this package.
package outbounds

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/node"
)

// Outbound is one sing-box outbound JSON object. It is a plain map so
// the JSON keys are exactly the sing-box field names; encoding/json
// sorts map keys, so Marshal output is deterministic.
type Outbound map[string]any

// Endpoint is one sing-box endpoint JSON object. WireGuard is the only
// endpoint type we produce: sing-box 1.14.7 has no "wireguard"
// outbound (spike §2), so a WireGuard exit lands here, not in
// Mapped.Outbound. A bridge config for a WireGuard exit therefore
// names the endpoint tag as route.final (see
// internal/dataplane/bridge); there is no outbound to be the
// default.
type Endpoint map[string]any

// Mapped is the result of mapping one exit: either an Outbound (all
// proxy protocols, direct, block) or an Endpoint (WireGuard), plus
// any warnings. Warnings are non-fatal downgrades the caller should
// surface (socks5h remote DNS, dropped quic/httpupgrade transport);
// an error means no usable sing-box object could be produced.
type Mapped struct {
	// Outbound is set for every protocol except WireGuard.
	Outbound Outbound
	// Endpoint is set only for WireGuard.
	Endpoint Endpoint
	// Warnings lists downgrades applied while mapping (see package doc).
	Warnings []string
}

// Tag returns the outbound/endpoint tag, or "" when neither is set.
func (m Mapped) Tag() string {
	if m.Outbound != nil {
		if tag, _ := m.Outbound["tag"].(string); tag != "" {
			return tag
		}
	}
	if m.Endpoint != nil {
		tag, _ := m.Endpoint["tag"].(string)
		return tag
	}
	return ""
}

// JSON marshals the mapped object (outbound, or endpoint for
// WireGuard) as indented JSON.
func (m Mapped) JSON() ([]byte, error) {
	switch {
	case m.Outbound != nil:
		return json.MarshalIndent(m.Outbound, "", "  ")
	case m.Endpoint != nil:
		return json.MarshalIndent(m.Endpoint, "", "  ")
	default:
		return nil, fmt.Errorf("nothing mapped")
	}
}

// Direct returns the direct outbound with the given tag.
func Direct(tag string) Outbound {
	return Outbound{"type": "direct", "tag": tag}
}

// Block returns the block outbound with the given tag.
func Block(tag string) Outbound {
	return Outbound{"type": "block", "tag": tag}
}

// FromURI parses raw (a proxy share URI) and maps it to a sing-box
// outbound. It is a convenience wrapper around node.Parse +
// FromParsed.
func FromURI(tag, raw string) (Mapped, error) {
	p, err := node.Parse(raw)
	if err != nil {
		return Mapped{}, err
	}
	return FromParsed(tag, p)
}

// FromExit maps one management-plane exit (internal/egress.Exit) to
// its sing-box object. URI exits map through FromParsed; WireGuard
// exits map through FromWireGuard; "direct" needs no parsed node.
// "router" (the smart rule-based exit) is not a sing-box outbound
// and is rejected here — routing lives in the Go layer.
func FromExit(tag string, e *egress.Exit) (Mapped, error) {
	if e == nil {
		return Mapped{}, fmt.Errorf("egress exit is required")
	}
	switch e.Type {
	case egress.TypeDirect:
		if tag == "" {
			return Mapped{}, fmt.Errorf("outbound tag is required")
		}
		return Mapped{Outbound: Direct(tag)}, nil
	case egress.TypeWireGuard:
		if e.WireGuard == nil {
			return Mapped{}, fmt.Errorf("wireguard exit %q has no WireGuard config", e.Name)
		}
		return FromWireGuard(tag, *e.WireGuard)
	case egress.TypeRouter:
		return Mapped{}, fmt.Errorf("exit %q is a router, not a sing-box outbound", e.Name)
	default:
		if e.Parsed == nil {
			return Mapped{}, fmt.Errorf("exit %q (%s) has no parsed node URI", e.Name, e.Type)
		}
		return FromParsed(tag, e.Parsed)
	}
}

// FromParsed maps one parsed node URI to its sing-box outbound.
// tag is the sing-box outbound tag (normally the exit name); it must
// be non-empty.
func FromParsed(tag string, p *node.Parsed) (Mapped, error) {
	if p == nil {
		return Mapped{}, fmt.Errorf("parsed node is required")
	}
	if tag == "" {
		return Mapped{}, fmt.Errorf("outbound tag is required")
	}
	if p.Server == "" {
		return Mapped{}, fmt.Errorf("parsed node %q has no server host", p.Scheme)
	}
	if p.Port < 1 || p.Port > 65535 {
		return Mapped{}, fmt.Errorf("parsed node %q has invalid port %d", p.Scheme, p.Port)
	}

	var warnings []string
	base := func(typ string) Outbound {
		return Outbound{
			"type":        typ,
			"tag":         tag,
			"server":      p.Server,
			"server_port": p.Port,
		}
	}

	switch p.Type {
	case "ss":
		return mapShadowsocks(tag, p, base)
	case "vmess":
		return mapVMess(tag, p, base, &warnings)
	case "trojan":
		return mapTrojan(tag, p, base, &warnings)
	case "vless":
		return mapVLess(tag, p, base, &warnings)
	case "hysteria2":
		return mapHysteria2(tag, p, base, &warnings)
	case "tuic":
		return mapTUIC(tag, p, base, &warnings)
	case "anytls":
		return mapAnyTLS(tag, p, base, &warnings)
	case "socks5":
		return mapSOCKS(tag, p, base, &warnings)
	case "http":
		return mapHTTP(tag, p, base, &warnings)
	default:
		return Mapped{}, fmt.Errorf("unsupported node type %q (scheme %q)", p.Type, p.Scheme)
	}
}

// FromWireGuard maps one parsed /etc/wireguard/pgw-*.conf to the
// sing-box WireGuard endpoint object (spike §2: WireGuard is an
// endpoint, not an outbound). tag is the endpoint tag (normally the
// exit name).
//
// Field mapping (mirrors lib/mihomo-router-config.py wg_to_proxy):
// Interface Address (v4, required; v6 optional) -> "address";
// PrivateKey -> "private_key"; Peer Endpoint host/port -> the peer's
// "address"/"port"; PublicKey -> peer "public_key"; PreSharedKey ->
// peer "pre_shared_key" (omitted when empty); AllowedIPs -> peer
// "allowed_ips" (default ["0.0.0.0/0"] when the conf has none, as
// wg_to_proxy does); MTU -> "mtu" (omitted when 0);
// PersistentKeepalive (seconds) -> peer
// "persistent_keepalive_interval" (omitted when 0). "system" is left
// at its default false (userspace wireguard-go, as mihomo does) and
// is not emitted.
func FromWireGuard(tag string, wg migrate.WireGuardExit) (Mapped, error) {
	if tag == "" {
		return Mapped{}, fmt.Errorf("endpoint tag is required")
	}
	if wg.PrivateKey == "" {
		return Mapped{}, fmt.Errorf("wireguard exit %q has no private key", wg.Name)
	}
	if wg.PublicKey == "" {
		return Mapped{}, fmt.Errorf("wireguard exit %q has no peer public key", wg.Name)
	}
	// sing-box check decodes every key and requires 32 bytes
	// ("decode pre shared key ... illegal base64 data"); fail here
	// with the exit name attached instead of at check time.
	for _, key := range []struct{ what, value string }{
		{"private key", wg.PrivateKey},
		{"peer public key", wg.PublicKey},
		{"pre-shared key", wg.PresharedKey},
	} {
		if key.value == "" {
			continue
		}
		raw, err := decodeBase64Key(key.value)
		if err != nil || len(raw) != 32 {
			return Mapped{}, fmt.Errorf("wireguard exit %q: %s must be a 32-byte base64 key", wg.Name, key.what)
		}
	}
	if wg.Address == "" {
		return Mapped{}, fmt.Errorf("wireguard exit %q has no interface address", wg.Name)
	}
	addresses, err := wireGuardAddresses(wg)
	if err != nil {
		return Mapped{}, err
	}
	peerHost := wg.Server
	peerPort := wg.Port
	if peerHost == "" {
		return Mapped{}, fmt.Errorf("wireguard exit %q has no peer endpoint", wg.Name)
	}
	if peerPort < 1 || peerPort > 65535 {
		peerPort = 51820
	}
	allowed := wg.AllowedIPs
	if len(allowed) == 0 {
		// wg_to_proxy defaults AllowedIPs to "0.0.0.0/0".
		allowed = []string{"0.0.0.0/0"}
	}
	for _, cidr := range allowed {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return Mapped{}, fmt.Errorf("wireguard exit %q has invalid allowed_ip %q: %v", wg.Name, cidr, err)
		}
	}
	peer := map[string]any{
		"address":     peerHost,
		"port":        peerPort,
		"public_key":  wg.PublicKey,
		"allowed_ips": allowed,
	}
	if wg.PresharedKey != "" {
		peer["pre_shared_key"] = wg.PresharedKey
	}
	if wg.PersistentKeepalive > 0 {
		// sing-box takes the keepalive as seconds (integer).
		peer["persistent_keepalive_interval"] = wg.PersistentKeepalive
	}
	ep := Endpoint{
		"type":        "wireguard",
		"tag":         tag,
		"address":     addresses,
		"private_key": wg.PrivateKey,
		"peers":       []any{peer},
	}
	if wg.MTU > 0 {
		ep["mtu"] = wg.MTU
	}
	return Mapped{Endpoint: ep}, nil
}

// wireGuardAddresses normalises the Interface Address fields to the
// CIDR list sing-box requires. A bare IP (no prefix) is widened to
// /32 (v4) or /128 (v6); anything else is an error.
func wireGuardAddresses(wg migrate.WireGuardExit) ([]string, error) {
	var out []string
	for _, addr := range []string{wg.Address, wg.IPv6} {
		if addr == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(addr); err == nil {
			out = append(out, addr)
			continue
		}
		if ip := net.ParseIP(addr); ip != nil {
			if ip.To4() != nil {
				out = append(out, addr+"/32")
			} else {
				out = append(out, addr+"/128")
			}
			continue
		}
		return nil, fmt.Errorf("wireguard exit %q has invalid interface address %q", wg.Name, addr)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("wireguard exit %q has no interface address", wg.Name)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Per-protocol mapping (spike §2)
// ---------------------------------------------------------------------------

// ss2022KeyBytes is the required decoded key length for each
// 2022-blake3 method. sing-box check rejects a 2022 password that is
// not a fixed-length base64 key ("decode key: illegal base64 data").
var ss2022KeyBytes = map[string]int{
	"2022-blake3-aes-128-gcm":       16,
	"2022-blake3-aes-256-gcm":       32,
	"2022-blake3-chacha20-poly1305": 32,
}

func mapShadowsocks(tag string, p *node.Parsed, base func(string) Outbound) (Mapped, error) {
	if p.Cipher == "" {
		return Mapped{}, fmt.Errorf("shadowsocks outbound %q has no method", tag)
	}
	if p.Cipher != "none" && p.Password == "" {
		return Mapped{}, fmt.Errorf("shadowsocks outbound %q has no password", tag)
	}
	if want, is2022 := ss2022KeyBytes[p.Cipher]; is2022 {
		key, err := decodeBase64Key(p.Password)
		if err != nil {
			return Mapped{}, fmt.Errorf("shadowsocks outbound %q: 2022 method %s password is not base64: %v", tag, p.Cipher, err)
		}
		if len(key) != want {
			return Mapped{}, fmt.Errorf("shadowsocks outbound %q: 2022 method %s password must be a %d-byte base64 key, got %d bytes", tag, p.Cipher, want, len(key))
		}
	}
	out := base("shadowsocks")
	out["method"] = p.Cipher
	out["password"] = p.Password
	// No "network" field: sing-box defaults to TCP+UDP, which is
	// the mihomo `udp: true` equivalent (spike §2, ss row).
	return Mapped{Outbound: out}, nil
}

// decodeBase64Key decodes a base64 key, accepting the standard and
// URL-safe alphabets, with or without padding (subscription 2022
// keys appear in both forms).
func decodeBase64Key(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if key, err := enc.DecodeString(s); err == nil {
			return key, nil
		}
	}
	return nil, fmt.Errorf("illegal base64 data")
}

var vmessSecurities = map[string]bool{
	"auto": true, "none": true, "zero": true,
	"aes-128-gcm": true, "chacha20-poly1305": true,
}

func mapVMess(tag string, p *node.Parsed, base func(string) Outbound, warnings *[]string) (Mapped, error) {
	if p.UUID == "" {
		return Mapped{}, fmt.Errorf("vmess outbound %q has no uuid", tag)
	}
	security := p.Cipher
	if security == "" {
		security = "auto"
	}
	if !vmessSecurities[security] {
		return Mapped{}, fmt.Errorf("vmess outbound %q: unsupported security %q", tag, security)
	}
	out := base("vmess")
	out["uuid"] = p.UUID
	out["alter_id"] = p.AlterID
	out["security"] = security
	if p.TLS {
		out["tls"] = tlsOptions(p.ServerName, p.SkipCertVerify)
	}
	if t, w, err := transport(p); err != nil {
		return Mapped{}, err
	} else {
		*warnings = append(*warnings, w...)
		if t != nil {
			out["transport"] = t
		}
	}
	// packet_encoding has no URI source; left unset (spike §2).
	return Mapped{Outbound: out, Warnings: *warnings}, nil
}

func mapTrojan(tag string, p *node.Parsed, base func(string) Outbound, warnings *[]string) (Mapped, error) {
	if p.Password == "" {
		return Mapped{}, fmt.Errorf("trojan outbound %q has no password", tag)
	}
	out := base("trojan")
	out["password"] = p.Password
	// Trojan is always TLS (the parser sets TLS unconditionally).
	out["tls"] = tlsOptions(p.ServerName, p.SkipCertVerify)
	if t, w, err := transport(p); err != nil {
		return Mapped{}, err
	} else {
		*warnings = append(*warnings, w...)
		if t != nil {
			out["transport"] = t
		}
	}
	return Mapped{Outbound: out, Warnings: *warnings}, nil
}

func mapVLess(tag string, p *node.Parsed, base func(string) Outbound, warnings *[]string) (Mapped, error) {
	if p.UUID == "" {
		return Mapped{}, fmt.Errorf("vless outbound %q has no uuid", tag)
	}
	if p.Flow != "" && p.Flow != "xtls-rprx-vision" {
		return Mapped{}, fmt.Errorf("vless outbound %q: unsupported flow %q", tag, p.Flow)
	}
	out := base("vless")
	out["uuid"] = p.UUID
	if p.Flow != "" {
		out["flow"] = p.Flow
	}
	if p.TLS {
		tls, err := vlessTLS(tag, p)
		if err != nil {
			return Mapped{}, err
		}
		out["tls"] = tls
	}
	if t, w, err := transport(p); err != nil {
		return Mapped{}, err
	} else {
		*warnings = append(*warnings, w...)
		if t != nil {
			out["transport"] = t
		}
	}
	return Mapped{Outbound: out, Warnings: *warnings}, nil
}

// vlessTLS builds the TLS object for VLESS, including Reality.
// Reality REQUIRES uTLS in sing-box 1.14.7
// (common/tls/reality_client.go: "uTLS is required by reality
// client"): a reality config without tls.utls fails at init, so the
// fingerprint is always emitted alongside reality (defaulting to
// "chrome", as the parser does when the URI omits fp).
func vlessTLS(tag string, p *node.Parsed) (map[string]any, error) {
	tls := tlsOptions(p.ServerName, p.SkipCertVerify)
	if !p.Reality {
		return tls, nil
	}
	if p.RealityPublicKey == "" {
		return nil, fmt.Errorf("vless outbound %q: reality requires a public key (pbk)", tag)
	}
	key, err := decodeBase64Key(p.RealityPublicKey)
	if err != nil {
		return nil, fmt.Errorf("vless outbound %q: reality public_key is not base64: %v", tag, err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("vless outbound %q: reality public_key must decode to 32 bytes, got %d", tag, len(key))
	}
	reality := map[string]any{
		"enabled":    true,
		"public_key": p.RealityPublicKey,
	}
	if p.RealityShortID != "" {
		sid, err := hex.DecodeString(p.RealityShortID)
		if err != nil {
			return nil, fmt.Errorf("vless outbound %q: reality short_id %q is not hex: %v", tag, p.RealityShortID, err)
		}
		if len(sid) > 8 {
			return nil, fmt.Errorf("vless outbound %q: reality short_id must be at most 8 bytes, got %d", tag, len(sid))
		}
		reality["short_id"] = p.RealityShortID
	}
	tls["reality"] = reality
	fp := p.Fingerprint
	if fp == "" {
		fp = "chrome"
	}
	if !utlsFingerprints[fp] {
		return nil, fmt.Errorf("vless outbound %q: unsupported utls fingerprint %q", tag, fp)
	}
	tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
	return tls, nil
}

// utlsFingerprints is the fingerprint vocabulary sing-box 1.14.7
// accepts for tls.utls.fingerprint.
var utlsFingerprints = map[string]bool{
	"chrome": true, "firefox": true, "safari": true,
	"ios": true, "android": true, "edge": true,
	"360": true, "qq": true, "random": true, "randomized": true,
}

func mapHysteria2(tag string, p *node.Parsed, base func(string) Outbound, warnings *[]string) (Mapped, error) {
	if p.Password == "" {
		return Mapped{}, fmt.Errorf("hysteria2 outbound %q has no password", tag)
	}
	out := base("hysteria2")
	out["password"] = p.Password
	if p.PortHopping != "" {
		ports, err := translatePortRange(p.PortHopping)
		if err != nil {
			return Mapped{}, fmt.Errorf("hysteria2 outbound %q: invalid mport %q: %v", tag, p.PortHopping, err)
		}
		// sing-box port ranges use ":", not "-": "20000-30000"
		// fails check with "bad port range" (spike §2.2).
		out["server_ports"] = []string{ports}
	}
	if p.Obfs != "" {
		obfs, err := hysteria2Obfs(tag, p)
		if err != nil {
			return Mapped{}, err
		}
		out["obfs"] = obfs
	}
	// Hysteria2 is always TLS; ServerName defaults to the host.
	out["tls"] = tlsOptions(p.ServerName, p.SkipCertVerify)
	// up_mbps / down_mbps / hop_interval have no URI source; unset.
	return Mapped{Outbound: out, Warnings: *warnings}, nil
}

// hysteria2Obfs maps the URI obfs to the sing-box obfs object.
//
// Decision (spike §8 item 10): obfs=gecko is an ERROR. A gecko obfs
// needs min/max_packet_size, which a share URI cannot express; the
// alternatives — silently dropping the obfs, or emitting a gecko
// object with invented packet sizes — would both misrepresent the
// node (the server expects obfuscated traffic the client would not
// send). Callers must fix the URI or drop the node deliberately.
func hysteria2Obfs(tag string, p *node.Parsed) (map[string]any, error) {
	switch p.Obfs {
	case "salamander":
		obfs := map[string]any{"type": "salamander"}
		if p.ObfsPassword != "" {
			obfs["password"] = p.ObfsPassword
		}
		return obfs, nil
	case "gecko":
		return nil, fmt.Errorf("hysteria2 outbound %q: obfs=gecko is not supported: it requires min/max_packet_size, which a share URI cannot express", tag)
	default:
		return nil, fmt.Errorf("hysteria2 outbound %q: unsupported obfs type %q", tag, p.Obfs)
	}
}

// translatePortRange converts a mihomo-style port range ("20000-30000"
// or a single port "8443") to sing-box server_ports form
// ("20000:30000" / "8443").
func translatePortRange(mport string) (string, error) {
	mport = strings.TrimSpace(mport)
	if lo, hi, ok := strings.Cut(mport, "-"); ok {
		loPort, err := parsePort(lo)
		if err != nil {
			return "", err
		}
		hiPort, err := parsePort(hi)
		if err != nil {
			return "", err
		}
		if loPort > hiPort {
			return "", fmt.Errorf("port range %q is reversed", mport)
		}
		return strconv.Itoa(loPort) + ":" + strconv.Itoa(hiPort), nil
	}
	port, err := parsePort(mport)
	if err != nil {
		return "", err
	}
	return strconv.Itoa(port), nil
}

func parsePort(s string) (int, error) {
	s = strings.TrimSpace(s)
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return n, nil
}

var tuicCongestionControls = map[string]bool{
	"cubic": true, "new_reno": true, "bbr": true,
}

var tuicUDPRelayModes = map[string]bool{
	"native": true, "quic": true,
}

func mapTUIC(tag string, p *node.Parsed, base func(string) Outbound, warnings *[]string) (Mapped, error) {
	if p.UUID == "" {
		return Mapped{}, fmt.Errorf("tuic outbound %q has no uuid", tag)
	}
	cc := p.CongestionController
	if cc == "" {
		cc = "bbr"
	}
	if !tuicCongestionControls[cc] {
		return Mapped{}, fmt.Errorf("tuic outbound %q: unsupported congestion_control %q", tag, cc)
	}
	mode := p.UDPRelayMode
	if mode == "" {
		mode = "native"
	}
	if !tuicUDPRelayModes[mode] {
		return Mapped{}, fmt.Errorf("tuic outbound %q: unsupported udp_relay_mode %q", tag, mode)
	}
	out := base("tuic")
	out["uuid"] = p.UUID
	if p.Password != "" {
		out["password"] = p.Password
	}
	out["congestion_control"] = cc
	out["udp_relay_mode"] = mode
	// TUIC is QUIC+TLS; the TLS object is always present.
	out["tls"] = tlsOptions(p.ServerName, p.SkipCertVerify)
	// zero_rtt_handshake / heartbeat have no URI source; unset.
	return Mapped{Outbound: out, Warnings: *warnings}, nil
}

func mapAnyTLS(tag string, p *node.Parsed, base func(string) Outbound, warnings *[]string) (Mapped, error) {
	if p.Password == "" {
		return Mapped{}, fmt.Errorf("anytls outbound %q has no password", tag)
	}
	out := base("anytls")
	out["password"] = p.Password
	out["tls"] = tlsOptions(p.ServerName, p.SkipCertVerify)
	// idle_session_* / min_idle_session have no URI source; unset.
	return Mapped{Outbound: out, Warnings: *warnings}, nil
}

func mapSOCKS(tag string, p *node.Parsed, base func(string) Outbound, warnings *[]string) (Mapped, error) {
	out := base("socks")
	out["version"] = "5"
	if p.Username != "" {
		out["username"] = p.Username
	}
	if p.Password != "" {
		out["password"] = p.Password
	}
	if p.RemoteDNS {
		// No sing-box outbound equivalent for socks5h remote DNS
		// (spike §2, §8 item 4). Downgrade, loudly: the outbound
		// is plain socks5 and name resolution stays with the Go
		// DNS / route layer; --check-exits probing must resolve
		// the target before dialling (or dial through the
		// outbound) instead of assuming the proxy resolves it.
		*warnings = append(*warnings,
			"socks5h remote DNS has no sing-box outbound equivalent: "+
				"mapped as plain socks5 (version 5); the proxy will NOT "+
				"resolve domain names remotely — resolution stays with "+
				"the Go DNS / route layer")
	}
	return Mapped{Outbound: out, Warnings: *warnings}, nil
}

func mapHTTP(tag string, p *node.Parsed, base func(string) Outbound, warnings *[]string) (Mapped, error) {
	out := base("http")
	if p.Username != "" {
		out["username"] = p.Username
	}
	if p.Password != "" {
		out["password"] = p.Password
	}
	if p.TLS {
		// https: TLS on, SNI is the host (spike §2, http row).
		out["tls"] = tlsOptions(p.ServerName, false)
	}
	// path / headers have no URI source; unset.
	return Mapped{Outbound: out, Warnings: *warnings}, nil
}

// ---------------------------------------------------------------------------
// Shared builders
// ---------------------------------------------------------------------------

// tlsOptions builds the sing-box OutboundTLSOptionsContainer "tls"
// object. "enabled" is always true when the object is present;
// "insecure" is only emitted when true (sing-box defaults it false),
// which keeps golden output free of default-valued keys.
func tlsOptions(serverName string, insecure bool) map[string]any {
	tls := map[string]any{"enabled": true}
	if serverName != "" {
		tls["server_name"] = serverName
	}
	if insecure {
		tls["insecure"] = true
	}
	return tls
}

// transport maps the parsed transport (spike §2.1) to the sing-box
// transport object. tcp / absent means "no transport key". ws, grpc
// and h2/http map directly. quic and httpupgrade are NOT mapped:
// the parser drops their parameters (exactly as
// lib/mihomo-exit-config.py does), so emitting a transport object
// would invent host/path values the URI never carried; instead a
// warning is returned and the outbound falls back to the default
// (TCP) transport. Any other unknown transport name is treated the
// same way — recorded, never invented.
func transport(p *node.Parsed) (map[string]any, []string, error) {
	switch strings.ToLower(p.Transport) {
	case "", "tcp":
		return nil, nil, nil
	case "ws", "websocket":
		path := p.WSPath
		if path == "" {
			path = "/"
		}
		t := map[string]any{"type": "ws", "path": path}
		if p.WSHost != "" {
			t["headers"] = map[string]any{"Host": p.WSHost}
		}
		return t, nil, nil
	case "grpc":
		t := map[string]any{"type": "grpc"}
		if p.GRPCServiceName != "" {
			t["service_name"] = p.GRPCServiceName
		}
		return t, nil, nil
	case "http", "h2":
		t := map[string]any{"type": "http"}
		if len(p.H2Hosts) > 0 {
			t["host"] = p.H2Hosts
		}
		if p.H2Path != "" {
			t["path"] = p.H2Path
		}
		return t, nil, nil
	case "quic", "httpupgrade":
		return nil, []string{
			"transport " + strconv.Quote(p.Transport) + " is recorded but not mapped: " +
				"the parser drops its host/path parameters (same as the mihomo script), " +
				"so no transport object is emitted and the outbound uses the default transport",
		}, nil
	default:
		return nil, []string{
			"transport " + strconv.Quote(p.Transport) + " is not recognised: " +
				"no transport object is emitted and the outbound uses the default transport",
		}, nil
	}
}
