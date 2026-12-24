// Package outbounds maps parsed exits to Mihomo v1.19.35 proxy entries.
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

// Outbound is one entry in the proxies list.
type Outbound map[string]any

// Endpoint keeps the existing Go API; its WireGuard value is a Mihomo proxy too.
type Endpoint map[string]any

// Mapped carries exactly one proxy and any non-fatal mapping warnings.
type Mapped struct {
	// Outbound is set for every protocol except WireGuard.
	Outbound Outbound
	// Endpoint is set only for WireGuard.
	Endpoint Endpoint
	Warnings []string
}

// Tag returns the outbound/endpoint tag, or "" when neither is set.
func (m Mapped) Tag() string {
	if m.Outbound != nil {
		if tag, _ := m.Outbound["name"].(string); tag != "" {
			return tag
		}
	}
	if m.Endpoint != nil {
		tag, _ := m.Endpoint["name"].(string)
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
	return Outbound{"type": "direct", "name": tag}
}

// Block returns a reject proxy with the given tag.
func Block(tag string) Outbound {
	return Outbound{"type": "reject", "name": tag}
}

// FromURI parses a share URI before mapping it.
func FromURI(tag, raw string) (Mapped, error) {
	p, err := node.Parse(raw)
	if err != nil {
		return Mapped{}, err
	}
	return FromParsed(tag, p)
}

// FromExit maps a concrete management-plane exit; routing remains in Go.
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
		return Mapped{}, fmt.Errorf("exit %q is a router, not a Mihomo proxy", e.Name)
	default:
		if e.Parsed == nil {
			return Mapped{}, fmt.Errorf("exit %q (%s) has no parsed node URI", e.Name, e.Type)
		}
		return FromParsed(tag, e.Parsed)
	}
}

// FromParsed maps the fields retained by node.Parse, rejecting unsupported transports.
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

	out := Outbound{"name": tag, "type": p.Type, "server": p.Server, "port": p.Port}
	if p.UDP {
		out["udp"] = true
	}
	if p.Type == "vmess" || p.Type == "vless" || p.Type == "tuic" {
		if p.UUID == "" {
			return Mapped{}, fmt.Errorf("%s outbound %q has no uuid", p.Type, tag)
		}
		out["uuid"] = p.UUID
	}
	switch p.Type {
	case "trojan", "hysteria2", "anytls":
		if p.Password == "" {
			return Mapped{}, fmt.Errorf("%s outbound %q has no password", p.Type, tag)
		}
	}
	if p.Password != "" || p.Type == "ss" {
		out["password"] = p.Password
	}
	if p.Username != "" {
		out["username"] = p.Username
	}
	if p.SkipCertVerify {
		out["skip-cert-verify"] = true
	}
	if p.ServerName != "" {
		key := "sni"
		if p.Type == "vmess" || p.Type == "vless" {
			key = "servername"
		}
		out[key] = p.ServerName
	}
	if p.Fingerprint != "" {
		out["client-fingerprint"] = p.Fingerprint
	}
	switch p.Type {
	case "ss":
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
			out["password"] = base64.StdEncoding.EncodeToString(key)
		}
		out["cipher"] = p.Cipher
	case "vmess":
		security := p.Cipher
		if security == "" {
			security = "auto"
		}
		if !vmessSecurities[security] {
			return Mapped{}, fmt.Errorf("vmess outbound %q: unsupported security %q", tag, security)
		}
		out["cipher"], out["alterId"], out["tls"] = security, p.AlterID, p.TLS
	case "vless":
		out["tls"] = p.TLS
		if p.Flow != "" {
			if p.Flow != "xtls-rprx-vision" {
				return Mapped{}, fmt.Errorf("vless outbound %q: unsupported flow %q", tag, p.Flow)
			}
			out["flow"] = p.Flow
		}
		if !p.Reality && (p.RealityPublicKey != "" || p.RealityShortID != "") {
			return Mapped{}, fmt.Errorf("reality options require reality")
		}
		if p.Reality {
			if !p.TLS {
				return Mapped{}, fmt.Errorf("reality requires TLS")
			}
			opts, err := realityOptions(tag, p)
			if err != nil {
				return Mapped{}, err
			}
			out["reality-opts"] = opts
			if p.Fingerprint == "" {
				out["client-fingerprint"] = "chrome"
			}
		}
	case "trojan", "anytls": // TLS is intrinsic to both protocols.
	case "hysteria2":
		if p.PortHopping != "" {
			ports := strings.Split(strings.ReplaceAll(p.PortHopping, "/", ","), ",")
			for i, v := range ports {
				r, err := portRange(v)
				if err != nil {
					return Mapped{}, fmt.Errorf("hysteria2 invalid mport: %w", err)
				}
				ports[i] = r
			}
			out["ports"] = strings.Join(ports, ",")
		}
		if p.Obfs == "" && p.ObfsPassword != "" {
			return Mapped{}, fmt.Errorf("hysteria2 obfs password requires an obfs type")
		}
		if p.Obfs != "" {
			if p.Obfs != "salamander" && p.Obfs != "gecko" {
				return Mapped{}, fmt.Errorf("unsupported obfs type %q", p.Obfs)
			}
			if p.ObfsPassword == "" {
				return Mapped{}, fmt.Errorf("hysteria2 missing obfs password")
			}
			out["obfs"], out["obfs-password"] = p.Obfs, p.ObfsPassword
		}
	case "tuic":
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
		out["congestion-controller"], out["udp-relay-mode"] = cc, mode
	case "http", "socks5":
		if p.TLS {
			out["tls"] = true
		}
	default:
		return Mapped{}, fmt.Errorf("unsupported node type %q (scheme %q)", p.Type, p.Scheme)
	}
	if p.RemoteDNS {
		warnings = append(warnings, "Mihomo forwards SOCKS5 TCP domains to the upstream SOCKS5 proxy; remote DNS is not guaranteed for UDP or other protocols")
	}
	if err := transport(out, p); err != nil {
		return Mapped{}, err
	}
	return Mapped{Outbound: out, Warnings: warnings}, nil
}

func transport(out Outbound, p *node.Parsed) error {
	n := strings.ToLower(p.Transport)
	if n == "" {
		n = p.Network
	}
	switch n {
	case "", "tcp":
		return nil
	case "ws", "websocket":
		path := p.WSPath
		if path == "" {
			path = "/"
		}
		opts := map[string]any{"path": path}
		if p.WSHost != "" {
			opts["headers"] = map[string]string{"Host": p.WSHost}
		}
		out["network"], out["ws-opts"] = "ws", opts
	case "grpc":
		out["network"], out["grpc-opts"] = "grpc", map[string]string{"grpc-service-name": p.GRPCServiceName}
	case "h2", "http":
		if p.Type == "trojan" {
			return fmt.Errorf("Mihomo does not support trojan h2 transport")
		}
		opts := map[string]any{"path": p.H2Path}
		if len(p.H2Hosts) > 0 {
			opts["host"] = p.H2Hosts
		}
		out["network"], out["h2-opts"] = "h2", opts
	default:
		return fmt.Errorf("unsupported %s transport %q: refusing TCP fallback", p.Type, n)
	}
	return nil
}

// FromWireGuard uses the peers form even for one peer: Mihomo's flat
// single-peer path synthesizes default routes instead of using AllowedIPs.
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
	for _, key := range []struct {
		what  string
		value *string
	}{
		{"private key", &wg.PrivateKey},
		{"peer public key", &wg.PublicKey},
		{"pre-shared key", &wg.PresharedKey},
	} {
		if *key.value == "" {
			continue
		}
		raw, err := decodeBase64Key(*key.value)
		if err != nil || len(raw) != 32 {
			return Mapped{}, fmt.Errorf("wireguard exit %q: %s must be a 32-byte base64 key", wg.Name, key.what)
		}
		*key.value = base64.StdEncoding.EncodeToString(raw)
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
	if peerPort < 0 || peerPort > 65535 || wg.MTU < 0 || wg.PersistentKeepalive < 0 || wg.PersistentKeepalive > 65535 {
		return Mapped{}, fmt.Errorf("invalid wireguard port, MTU or keepalive")
	}
	if peerPort == 0 {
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
		"server":      peerHost,
		"port":        peerPort,
		"public-key":  wg.PublicKey,
		"allowed-ips": allowed,
	}
	if wg.PresharedKey != "" {
		peer["pre-shared-key"] = wg.PresharedKey
	}
	ep := Endpoint{"name": tag, "type": "wireguard", "udp": true, "ip": addresses[0], "private-key": wg.PrivateKey, "peers": []any{peer}}
	if len(addresses) > 1 {
		ep["ipv6"] = addresses[1]
	}
	if wg.PersistentKeepalive > 0 {
		ep["persistent-keepalive"] = wg.PersistentKeepalive
	}
	if wg.MTU > 0 {
		ep["mtu"] = wg.MTU
	}
	return Mapped{Endpoint: ep}, nil
}

// wireGuardAddresses normalises the Interface Address fields to the
// CIDRs Mihomo accepts. A bare IP (no prefix) is widened to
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

var ss2022KeyBytes = map[string]int{
	"2022-blake3-aes-128-gcm":       16,
	"2022-blake3-aes-256-gcm":       32,
	"2022-blake3-chacha20-poly1305": 32,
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

func realityOptions(tag string, p *node.Parsed) (map[string]any, error) {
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
	reality := map[string]any{"public-key": base64.RawURLEncoding.EncodeToString(key)}
	if p.RealityShortID != "" {
		sid, err := hex.DecodeString(p.RealityShortID)
		if err != nil {
			return nil, fmt.Errorf("vless outbound %q: reality short_id %q is not hex: %v", tag, p.RealityShortID, err)
		}
		if len(sid) > 8 {
			return nil, fmt.Errorf("vless outbound %q: reality short_id must be at most 8 bytes, got %d", tag, len(sid))
		}
		reality["short-id"] = p.RealityShortID
	}
	fp := p.Fingerprint
	if fp == "" {
		fp = "chrome"
	}
	if !utlsFingerprints[fp] {
		return nil, fmt.Errorf("vless outbound %q: unsupported utls fingerprint %q", tag, fp)
	}
	return reality, nil
}

var utlsFingerprints = map[string]bool{
	"chrome": true, "firefox": true, "safari": true,
	"ios": true, "android": true, "edge": true,
	"360": true, "qq": true, "random": true, "randomized": true,
}

func portRange(mport string) (string, error) {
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
		return strconv.Itoa(loPort) + "-" + strconv.Itoa(hiPort), nil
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
