// Package node parses supported proxy share URIs into durable egress metadata.
//
// The parsing rules mirror lib/mihomo-exit-config.py (read, never executed):
// every accept/reject decision and every extracted field follows what that
// script puts into the mihomo proxy object for the same URI. Where this
// package deliberately deviates, the deviation is called out in a comment
// (see Parse, parseVMess and parseHTTP).
//
// Parse returns the rich result; ParseURI keeps the original narrow
// contract and returns only the config.EgressConfig view, so existing
// callers (notably internal/manage) keep working unchanged.
package node

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Xiuyixx/5GPN-X/internal/config"
)

// Parsed is the full result of parsing one proxy share URI.
//
// It embeds config.EgressConfig, which carries the durable fields
// (Name/Type/Server/Addr/DisplayName/URI); Type is the normalised mihomo
// proxy type ("hysteria2" for hy2://, "socks5" for socks:// and
// socks5h://, "http" for https://), Server is the bare hostname and Addr
// is "host:port". The remaining fields are the protocol details that
// mihomo-exit-config.py puts into the proxy object, plus the few query
// parameters it drops but the data plane still needs (notably the
// Hysteria2 port-hopping range "mport" and the raw transport name).
type Parsed struct {
	config.EgressConfig

	// Scheme is the URI scheme exactly as written, lower-cased
	// ("hy2", "https", "socks", ...); Type is the normalised form.
	Scheme string `json:"scheme,omitempty"`
	// Port is the effective port (scheme default applied when absent).
	Port int `json:"port,omitempty"`
	// Username / Password are the proxy credentials. For trojan,
	// hysteria2 and anytls the password is the URI username (the
	// script ignores a password part there); for tuic see UUID.
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// UUID is the vmess / vless / tuic identity.
	UUID string `json:"uuid,omitempty"`
	// Cipher is the ss method or the vmess scy ("auto" when absent).
	Cipher string `json:"cipher,omitempty"`
	// AlterID is the vmess alterId.
	AlterID int `json:"alter_id,omitempty"`
	// TLS is true exactly when the script sets "tls": true on the
	// proxy (trojan always, vless with security tls/reality, vmess
	// with a tls flag, https). Hysteria2/TUIC/AnyTLS carry no tls key
	// in the script; their SNI still lands in ServerName.
	TLS bool `json:"tls,omitempty"`
	// ServerName is the TLS SNI / mihomo "servername" (trojan/vless/
	// vmess) or the top-level "sni" (hysteria2/tuic/anytls).
	ServerName string `json:"server_name,omitempty"`
	// SkipCertVerify mirrors "skip-cert-verify".
	SkipCertVerify bool `json:"skip_cert_verify,omitempty"`
	// UDP is true when the script sets "udp": true on the proxy
	// (every scheme except http/https).
	UDP bool `json:"udp,omitempty"`
	// Network is the mihomo transport network the script derives:
	// "ws", "grpc" or "h2", empty for tcp and for transports the
	// script does not map (quic, httpupgrade, ...). Transport keeps
	// the raw value in that case.
	Network string `json:"network,omitempty"`
	// Transport is the raw transport name, lower-cased ("tcp" when
	// the URI names none).
	Transport string `json:"transport,omitempty"`
	// WSPath / WSHost are the ws-opts path and Host header.
	WSPath string `json:"ws_path,omitempty"`
	WSHost string `json:"ws_host,omitempty"`
	// GRPCServiceName is the grpc-opts service name.
	GRPCServiceName string `json:"grpc_service_name,omitempty"`
	// H2Path / H2Hosts are the h2-opts path and host list.
	H2Path  string   `json:"h2_path,omitempty"`
	H2Hosts []string `json:"h2_hosts,omitempty"`
	// Flow is the vless flow (e.g. "xtls-rprx-vision").
	Flow string `json:"flow,omitempty"`
	// Reality is true for vless with security=reality.
	Reality bool `json:"reality,omitempty"`
	// RealityPublicKey / RealityShortID are the reality-opts
	// public-key and short-id (pbk/sid); Fingerprint is the
	// client-fingerprint ("chrome" when the URI omits fp).
	RealityPublicKey string `json:"reality_public_key,omitempty"`
	RealityShortID   string `json:"reality_short_id,omitempty"`
	Fingerprint      string `json:"fingerprint,omitempty"`
	// Obfs / ObfsPassword are the hysteria2 obfs type (e.g.
	// "salamander") and obfs-password.
	Obfs         string `json:"obfs,omitempty"`
	ObfsPassword string `json:"obfs_password,omitempty"`
	// PortHopping is the raw hysteria2 "mport" query value
	// (e.g. "20000-30000"). The script drops it; the data plane
	// needs it, so it is kept here verbatim.
	PortHopping string `json:"port_hopping,omitempty"`
	// UDPRelayMode / CongestionController are the tuic
	// udp_relay_mode ("native" default) and congestion_control
	// ("bbr" default).
	UDPRelayMode         string `json:"udp_relay_mode,omitempty"`
	CongestionController string `json:"congestion_controller,omitempty"`
	// RemoteDNS mirrors the script's sniffer trigger: true for
	// socks5h://, or when PGW_REMOTE_DNS is truthy.
	RemoteDNS bool `json:"remote_dns,omitempty"`
}

// Parse parses one proxy share URI into its rich result.
//
// Deviations from mihomo-exit-config.py, both deliberate and documented:
//   - vmess:// base64 payloads may carry a #fragment remark. The script
//     base64-decodes the fragment as well and therefore rejects such
//     URIs; here the fragment is stripped first, like every other
//     scheme, and used as the remark.
//   - http(s):// is only treated as a proxy URI when it carries a
//     userinfo or an explicit port. The script accepts a bare
//     http://host (default port 80), which is indistinguishable from
//     an ordinary URL; callers pass proxy URIs, so a bare URL is
//     rejected here instead.
//   - vmess:// additionally accepts the Xray URL form
//     (vmess://uuid@host:port?...) and the Shadowrocket form
//     (vmess://base64("cipher:uuid@host:port?...")), which the script
//     does not parse at all (it only knows the v2rayN base64-JSON
//     form). Both map onto the same proxy fields as the JSON form.
func Parse(raw string) (*Parsed, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("invalid proxy URI")
	}
	idx := strings.Index(trimmed, "://")
	if idx <= 0 {
		return nil, fmt.Errorf("invalid proxy URI")
	}
	scheme := strings.ToLower(trimmed[:idx])
	switch scheme {
	case "ss", "vmess", "trojan", "vless", "hysteria2", "hy2", "tuic", "anytls",
		"socks5h", "socks5", "socks", "http", "https":
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", scheme)
	}
	after := trimmed[idx+3:]
	remark := ""
	if i := strings.Index(after, "#"); i >= 0 {
		remark = unquoteLenient(after[i+1:])
		after = after[:i]
	}

	p := &Parsed{Scheme: scheme}
	var host string
	var port int
	var err error
	switch scheme {
	case "ss":
		host, port, err = parseSS(p, after)
	case "vmess":
		host, port, err = parseVMess(p, after)
	case "trojan":
		host, port, err = parseTrojan(p, after)
	case "vless":
		host, port, err = parseVLess(p, after)
	case "hysteria2", "hy2":
		host, port, err = parseHysteria2(p, after)
	case "tuic":
		host, port, err = parseTUIC(p, after)
	case "anytls":
		host, port, err = parseAnyTLS(p, after)
	case "socks5h", "socks5", "socks":
		host, port, err = parseSocks(p, after)
	case "http", "https":
		host, port, err = parseHTTP(p, scheme, after)
	}
	if err != nil {
		return nil, err
	}
	if host == "" {
		return nil, fmt.Errorf("proxy URI missing server host")
	}

	// Remark: fragment wins; a vmess ps is the display name only when
	// there is no fragment (parseVMess stashes it in DisplayName).
	displayName := remark
	if displayName == "" {
		displayName = p.DisplayName
	}
	name := remark
	if name == "" {
		name = host
	}
	p.Port = port
	p.DisplayName = displayName
	p.EgressConfig = config.EgressConfig{
		Name:        name,
		Type:        normalizeType(scheme),
		Server:      host,
		Addr:        net.JoinHostPort(host, strconv.Itoa(port)),
		DisplayName: displayName,
		URI:         trimmed,
	}
	// mihomo-exit-config.py main(): PGW_USER / PGW_PASS override the
	// URI credentials, but only for socks5 and http proxies.
	if typ := normalizeType(scheme); typ == "socks5" || typ == "http" {
		if v := os.Getenv("PGW_USER"); v != "" {
			p.Username = v
		}
		if v := os.Getenv("PGW_PASS"); v != "" {
			p.Password = v
		}
	}
	p.RemoteDNS = scheme == "socks5h" || truthy(os.Getenv("PGW_REMOTE_DNS"))
	return p, nil
}

// ParseURI parses one proxy share URI into the durable egress metadata.
//
// It is a compatibility wrapper around Parse: the returned
// config.EgressConfig carries Name (fragment, else hostname), the
// normalised Type, Server (bare hostname), Addr ("host:port"),
// DisplayName (fragment, else vmess ps) and the original URI.
func ParseURI(raw string) (config.EgressConfig, error) {
	p, err := Parse(raw)
	if err != nil {
		return config.EgressConfig{}, err
	}
	return p.EgressConfig, nil
}

// normalizeType maps a URI scheme to the mihomo proxy type the script
// emits for it.
func normalizeType(scheme string) string {
	switch scheme {
	case "hysteria2", "hy2":
		return "hysteria2"
	case "socks5h", "socks5", "socks":
		return "socks5"
	case "http", "https":
		return "http"
	default:
		return scheme
	}
}

// ---------------------------------------------------------------------------
// ss://
// ---------------------------------------------------------------------------

func parseSS(p *Parsed, after string) (string, int, error) {
	// The script strips fragment and query before parsing.
	rest := after
	if i := strings.Index(rest, "?"); i >= 0 {
		rest = rest[:i]
	}
	if strings.Contains(rest, "@") {
		userinfo, server := splitLast(rest, "@")
		method, password, err := decodeSSUserinfo(userinfo)
		if err != nil {
			return "", 0, err
		}
		host, port, err := parseHostPortStrict(server)
		if err != nil {
			return "", 0, err
		}
		p.Cipher, p.Password, p.UDP = method, password, true
		return host, port, nil
	}
	decoded, err := b64decodeAny(rest)
	if err != nil {
		return "", 0, fmt.Errorf("invalid ss:// payload")
	}
	if !strings.Contains(decoded, "@") || !strings.Contains(decoded, ":") {
		return "", 0, fmt.Errorf("invalid legacy ss:// payload")
	}
	creds, server := splitLast(decoded, "@")
	// The script does NOT unquote the legacy password.
	method, password, _ := strings.Cut(creds, ":")
	host, port, err := parseHostPortStrict(server)
	if err != nil {
		return "", 0, err
	}
	p.Cipher, p.Password, p.UDP = method, password, true
	return host, port, nil
}

// decodeSSUserinfo mirrors the script: a base64 userinfo whose decoded
// form is "<method>:<password>" with a method matching ^[a-z0-9-]+$
// wins; anything else falls back to the plaintext form, which is
// unquoted twice (once on the whole value, once on the password).
func decodeSSUserinfo(value string) (string, string, error) {
	if decoded, err := b64decodeAny(value); err == nil && strings.Contains(decoded, ":") {
		method, password, _ := strings.Cut(decoded, ":")
		if validSSMethod(method) {
			return method, unquoteLenient(password), nil
		}
	}
	v := unquoteLenient(value)
	if !strings.Contains(v, ":") {
		return "", "", fmt.Errorf("cannot parse ss:// credentials")
	}
	method, password, _ := strings.Cut(v, ":")
	return method, unquoteLenient(password), nil
}

func validSSMethod(method string) bool {
	if method == "" {
		return false
	}
	for _, r := range method {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// vmess://
// ---------------------------------------------------------------------------

func parseVMess(p *Parsed, after string) (string, int, error) {
	payload := after
	if decoded, err := b64decodeAny(payload); err == nil {
		trimmed := strings.TrimSpace(decoded)
		if strings.HasPrefix(trimmed, "{") {
			var data map[string]any
			if err := json.Unmarshal([]byte(trimmed), &data); err != nil {
				return "", 0, fmt.Errorf("invalid vmess:// payload: %v", err)
			}
			return parseVMessJSON(p, data)
		}
		// Shadowrocket form: base64("cipher:uuid@host:port?...").
		if strings.Contains(decoded, "@") {
			if host, port, ok := parseVMessShadowrocket(p, decoded); ok {
				return host, port, nil
			}
		}
	}
	// Xray URL form: vmess://uuid@host:port?query.
	return parseVMessURL(p, payload)
}

// parseVMessJSON handles the v2rayN base64-JSON form.
func parseVMessJSON(p *Parsed, data map[string]any) (string, int, error) {
	host, err := jsonString(data["add"])
	if err != nil || host == "" {
		return "", 0, fmt.Errorf("proxy URI missing server host")
	}
	port, err := jsonPort(data["port"], 443)
	if err != nil {
		return "", 0, err
	}
	alterID, err := jsonInt(data["aid"], 0)
	if err != nil {
		return "", 0, fmt.Errorf("invalid vmess:// payload: alterId: %v", err)
	}
	cipher := jsonStringOrEmpty(data["scy"])
	if cipher == "" {
		cipher = "auto"
	}
	p.UUID = jsonStringOrEmpty(data["id"])
	p.AlterID = alterID
	p.Cipher = cipher
	p.UDP = true
	// The script treats tls as "tls"/"true"/"1" after stringifying.
	switch lowerStringify(data["tls"]) {
	case "tls", "true", "1":
		p.TLS = true
		p.ServerName = firstNonEmpty(jsonStringOrEmpty(data["sni"]), jsonStringOrEmpty(data["host"]), host)
	}
	applyTransport(p, jsonStringOrEmpty(data["net"]), jsonStringOrEmpty(data["host"]), jsonStringOrEmpty(data["path"]), "")
	if ps := jsonStringOrEmpty(data["ps"]); ps != "" {
		p.DisplayName = ps
	}
	return host, port, nil
}

// parseVMessShadowrocket parses the decoded inner string of the
// Shadowrocket form: "cipher:uuid@host:port?query" (cipher optional,
// default "auto"). It reports ok=false when the string is not such a
// form, so the caller can fall through to the Xray URL form.
func parseVMessShadowrocket(p *Parsed, decoded string) (string, int, bool) {
	inner, queryStr, _ := strings.Cut(decoded, "?")
	if !strings.Contains(inner, "@") {
		return "", 0, false
	}
	creds, server := splitLast(inner, "@")
	cipher, uuid := "auto", creds
	if strings.Contains(creds, ":") {
		cipher, uuid, _ = strings.Cut(creds, ":")
	}
	if cipher == "" {
		cipher = "auto"
	}
	if uuid == "" {
		return "", 0, false
	}
	host, port, err := parseHostPortStrict(server)
	if err != nil {
		return "", 0, false
	}
	q := parseQuery(queryStr)
	alterID := 0
	if s := firstNonEmpty(q["alterId"], q["aid"]); s != "" {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			return "", 0, false
		}
		alterID = n
	}
	p.UUID = uuid
	p.Cipher = cipher
	p.AlterID = alterID
	p.UDP = true
	switch strings.ToLower(q["tls"]) {
	case "1", "true", "tls":
		p.TLS = true
		p.ServerName = firstNonEmpty(q["sni"], q["host"], host)
	}
	applyTransport(p, firstNonEmpty(q["net"], q["type"]), q["host"], q["path"],
		firstNonEmpty(q["serviceName"], q["service_name"]))
	return host, port, true
}

// parseVMessURL parses the Xray URL form: vmess://uuid@host:port?query.
func parseVMessURL(p *Parsed, payload string) (string, int, error) {
	beforeQ, queryStr, _ := strings.Cut(payload, "?")
	auth := beforeQ
	if i := strings.Index(auth, "/"); i >= 0 {
		auth = auth[:i]
	}
	if !strings.Contains(auth, "@") {
		return "", 0, fmt.Errorf("invalid vmess:// payload")
	}
	uuidPart, hostport := splitLast(auth, "@")
	uuid := unquoteLenient(uuidPart)
	if uuid == "" {
		return "", 0, fmt.Errorf("invalid vmess:// payload")
	}
	host, port, err := parseHostPortOrDefault(hostport, 443)
	if err != nil {
		return "", 0, err
	}
	q := parseQuery(queryStr)
	if s := firstNonEmpty(q["alterId"], q["aid"]); s != "" {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			return "", 0, fmt.Errorf("invalid vmess:// payload: alterId: %v", err)
		}
		p.AlterID = n
	}
	p.UUID = uuid
	p.Cipher = firstNonEmpty(q["scy"], q["encryption"], q["cipher"])
	if p.Cipher == "" {
		p.Cipher = "auto"
	}
	p.UDP = true
	security := strings.ToLower(q["security"])
	if security == "tls" || security == "true" || security == "1" ||
		truthy(q["tls"]) || strings.ToLower(q["tls"]) == "tls" {
		p.TLS = true
		p.ServerName = firstNonEmpty(q["sni"], q["host"], host)
	}
	applyTransport(p, firstNonEmpty(q["type"], q["net"]), q["host"], q["path"],
		firstNonEmpty(q["serviceName"], q["service_name"]))
	return host, port, nil
}

// ---------------------------------------------------------------------------
// URL-style schemes: trojan, vless, hysteria2, tuic, anytls, http(s)
// ---------------------------------------------------------------------------

// authority is the parsed "userinfo@host:port" part of a URI. Username
// and password are kept raw (still percent-encoded); callers unquote
// exactly where the script does.
type authority struct {
	username    string
	password    string
	hasUserinfo bool
	hasPassword bool
	host        string
	portStr     string
	hasPort     bool
}

// parseURLStyle splits the post-scheme remainder into its authority and
// its first-value query map (mirroring urllib.parse.parse_qs: blank
// values dropped, first duplicate wins, "+" decoded as space).
func parseURLStyle(after string) (authority, map[string]string, error) {
	beforeQ, queryStr, _ := strings.Cut(after, "?")
	authStr := beforeQ
	if i := strings.Index(authStr, "/"); i >= 0 {
		authStr = authStr[:i]
	}
	a, err := parseAuthority(authStr)
	if err != nil {
		return authority{}, nil, err
	}
	return a, parseQuery(queryStr), nil
}

func parseAuthority(auth string) (authority, error) {
	var a authority
	hostport := auth
	if i := strings.LastIndex(auth, "@"); i >= 0 {
		a.hasUserinfo = true
		userinfo := auth[:i]
		hostport = auth[i+1:]
		if u, pw, ok := strings.Cut(userinfo, ":"); ok {
			a.username, a.password, a.hasPassword = u, pw, true
		} else {
			a.username = userinfo
		}
	}
	host, portStr, hasPort, err := splitHostPort(hostport)
	if err != nil {
		return a, err
	}
	// urllib.parse .hostname lower-cases the host.
	a.host = strings.ToLower(host)
	a.portStr, a.hasPort = portStr, hasPort
	return a, nil
}

// portOrDefault mirrors the script's parsed_port: absent (or zero) port
// falls back to the scheme default; a non-numeric or out-of-range port
// is an error.
func portOrDefault(a authority, def int) (int, error) {
	if !a.hasPort || a.portStr == "" {
		return def, nil
	}
	p, err := strconv.Atoi(strings.TrimSpace(a.portStr))
	if err != nil {
		return 0, fmt.Errorf("invalid proxy URI port: %s", a.portStr)
	}
	if p < 0 || p > 65535 {
		return 0, fmt.Errorf("proxy URI port out of range: %s", a.portStr)
	}
	if p == 0 {
		return def, nil
	}
	return p, nil
}

func parseTrojan(p *Parsed, after string) (string, int, error) {
	a, q, err := parseURLStyle(after)
	if err != nil {
		return "", 0, err
	}
	if a.host == "" {
		return "", 0, fmt.Errorf("proxy URI missing server host")
	}
	port, err := portOrDefault(a, 443)
	if err != nil {
		return "", 0, err
	}
	// The script takes the password from the username part only.
	p.Password = unquoteLenient(a.username)
	p.TLS = true
	p.ServerName = firstNonEmpty(q["sni"], q["peer"], a.host)
	p.SkipCertVerify = truthy(q["allowInsecure"])
	p.UDP = true
	applyTransport(p, q["type"], q["host"], q["path"],
		firstNonEmpty(q["serviceName"], q["service_name"]))
	return a.host, port, nil
}

func parseVLess(p *Parsed, after string) (string, int, error) {
	a, q, err := parseURLStyle(after)
	if err != nil {
		return "", 0, err
	}
	if a.host == "" {
		return "", 0, fmt.Errorf("proxy URI missing server host")
	}
	port, err := portOrDefault(a, 443)
	if err != nil {
		return "", 0, err
	}
	p.UUID = unquoteLenient(a.username)
	p.UDP = true
	if q["flow"] != "" {
		p.Flow = q["flow"]
	}
	security := strings.ToLower(q["security"])
	if security == "" {
		security = "tls" // the script defaults an absent security to tls
	}
	if security == "tls" || security == "reality" {
		p.TLS = true
		p.ServerName = firstNonEmpty(q["sni"], a.host)
		p.SkipCertVerify = truthy(q["allowInsecure"])
	}
	if security == "reality" {
		publicKey := firstNonEmpty(q["pbk"], q["public_key"])
		if publicKey == "" {
			return "", 0, fmt.Errorf("vless reality URI missing public key (pbk)")
		}
		p.Reality = true
		p.RealityPublicKey = publicKey
		p.RealityShortID = firstNonEmpty(q["sid"], q["short_id"])
		p.Fingerprint = q["fp"]
		if p.Fingerprint == "" {
			p.Fingerprint = "chrome"
		}
	}
	applyTransport(p, firstNonEmpty(q["type"], q["transport"]), q["host"], q["path"],
		firstNonEmpty(q["serviceName"], q["service_name"]))
	return a.host, port, nil
}

func parseHysteria2(p *Parsed, after string) (string, int, error) {
	a, q, err := parseURLStyle(after)
	if err != nil {
		return "", 0, err
	}
	if a.host == "" {
		return "", 0, fmt.Errorf("proxy URI missing server host")
	}
	port, err := portOrDefault(a, 443)
	if err != nil {
		return "", 0, err
	}
	// The script takes the password from the username part only and
	// sets no "tls" key; sni / skip-cert-verify are top-level.
	p.Password = unquoteLenient(a.username)
	p.ServerName = firstNonEmpty(q["sni"], a.host)
	p.SkipCertVerify = truthy(q["insecure"])
	p.UDP = true
	if q["obfs"] != "" {
		p.Obfs = q["obfs"]
		p.ObfsPassword = firstNonEmpty(q["obfs-password"], q["obfs_password"])
	}
	// The script ignores mport; keep it verbatim for the data plane.
	p.PortHopping = q["mport"]
	return a.host, port, nil
}

func parseTUIC(p *Parsed, after string) (string, int, error) {
	a, q, err := parseURLStyle(after)
	if err != nil {
		return "", 0, err
	}
	if a.host == "" {
		return "", 0, fmt.Errorf("proxy URI missing server host")
	}
	port, err := portOrDefault(a, 443)
	if err != nil {
		return "", 0, err
	}
	// The script splits the unquoted username on ":"; only when it has
	// no ":" does the password come from the URI password part.
	rawUser := unquoteLenient(a.username)
	if strings.Contains(rawUser, ":") {
		p.UUID, p.Password, _ = strings.Cut(rawUser, ":")
	} else {
		p.UUID = rawUser
		p.Password = unquoteLenient(a.password)
	}
	p.ServerName = firstNonEmpty(q["sni"], a.host)
	p.SkipCertVerify = truthy(q["allow_insecure"])
	p.UDP = true
	p.UDPRelayMode = q["udp_relay_mode"]
	if p.UDPRelayMode == "" {
		p.UDPRelayMode = "native"
	}
	p.CongestionController = q["congestion_control"]
	if p.CongestionController == "" {
		p.CongestionController = "bbr"
	}
	return a.host, port, nil
}

func parseAnyTLS(p *Parsed, after string) (string, int, error) {
	a, q, err := parseURLStyle(after)
	if err != nil {
		return "", 0, err
	}
	if a.host == "" {
		return "", 0, fmt.Errorf("proxy URI missing server host")
	}
	port, err := portOrDefault(a, 443)
	if err != nil {
		return "", 0, err
	}
	// Like trojan/hysteria2, the password is the username part only.
	p.Password = unquoteLenient(a.username)
	p.ServerName = firstNonEmpty(q["sni"], a.host)
	p.SkipCertVerify = truthy(q["insecure"])
	p.UDP = true
	return a.host, port, nil
}

// ---------------------------------------------------------------------------
// socks:// / http(s)://
// ---------------------------------------------------------------------------

func parseSocks(p *Parsed, after string) (string, int, error) {
	// The script does NOT strip the query/fragment before splitting
	// off the userinfo (parse_hostport strips them from the hostport).
	rest := after
	userinfo, hostport := "", rest
	if strings.Contains(rest, "@") {
		userinfo, hostport = splitLast(rest, "@")
	}
	host, port, err := parseHostPortStrict(hostport)
	if err != nil {
		return "", 0, err
	}
	// The script does NOT unquote socks credentials.
	if userinfo != "" {
		user, password, _ := strings.Cut(userinfo, ":")
		p.Username = user
		p.Password = password
	}
	p.UDP = true
	return host, port, nil
}

func parseHTTP(p *Parsed, scheme, after string) (string, int, error) {
	a, _, err := parseURLStyle(after)
	if err != nil {
		return "", 0, err
	}
	if a.host == "" {
		return "", 0, fmt.Errorf("proxy URI missing server host")
	}
	// A bare http(s)://host is an ordinary URL, not a proxy URI.
	if !a.hasUserinfo && !a.hasPort {
		return "", 0, fmt.Errorf("http(s) URI without userinfo or port looks like a plain URL, not a proxy")
	}
	def := 80
	if scheme == "https" {
		def = 443
	}
	port, err := portOrDefault(a, def)
	if err != nil {
		return "", 0, err
	}
	if a.username != "" {
		p.Username = unquoteLenient(a.username)
	}
	if a.hasPassword && a.password != "" {
		p.Password = unquoteLenient(a.password)
	}
	if scheme == "https" {
		p.TLS = true
		p.ServerName = a.host
	}
	return a.host, port, nil
}

// ---------------------------------------------------------------------------
// Transport mapping (mirrors the script's transport_fields)
// ---------------------------------------------------------------------------

// applyTransport maps a transport name plus host/path/service onto the
// mihomo network fields. Only ws, grpc and http/h2 produce a Network;
// anything else (tcp, quic, httpupgrade, ...) leaves Network empty
// while Transport still records the raw name.
func applyTransport(p *Parsed, network, host, path, service string) {
	n := strings.ToLower(strings.TrimSpace(network))
	if n == "" {
		n = "tcp"
	}
	p.Transport = n
	switch n {
	case "ws", "websocket":
		p.Network = "ws"
		// The query value was already decoded once by parseQuery
		// (or is raw JSON); this second unquote is the script's
		// unquote() inside transport_fields.
		p.WSPath = unquoteLenient(firstNonEmpty(path, "/"))
		if host != "" {
			p.WSHost = host
		}
	case "grpc":
		p.Network = "grpc"
		svc := service
		if svc == "" {
			svc = strings.TrimLeft(path, "/")
		}
		p.GRPCServiceName = unquoteLenient(svc)
	case "http", "h2":
		p.Network = "h2"
		p.H2Path = unquoteLenient(firstNonEmpty(path, "/"))
		if host != "" {
			p.H2Hosts = []string{host}
		}
	}
}

// ---------------------------------------------------------------------------
// Low-level helpers mirroring the script's primitives
// ---------------------------------------------------------------------------

func truthy(value string) bool {
	switch strings.ToLower(value) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func splitLast(s, sep string) (string, string) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):]
	}
	return s, ""
}

// b64decodeAny mirrors the script's b64decode_any: strip, pad, try
// URL-safe then standard base64, require valid UTF-8. Python's
// b64decode with validate=False discards non-alphabet characters, so
// those are filtered out first.
func b64decodeAny(value string) (string, error) {
	var cleaned strings.Builder
	for _, r := range strings.TrimSpace(value) {
		if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' ||
			r == '+' || r == '/' || r == '-' || r == '_' || r == '=' {
			cleaned.WriteRune(r)
		}
	}
	s := cleaned.String()
	if s == "" {
		return "", nil
	}
	padded := s + strings.Repeat("=", (4-len(s)%4)%4)
	for _, enc := range []*base64.Encoding{base64.URLEncoding, base64.StdEncoding} {
		raw, err := enc.DecodeString(padded)
		if err != nil || !utf8.Valid(raw) {
			continue
		}
		return string(raw), nil
	}
	return "", fmt.Errorf("not base64")
}

// unquoteLenient percent-decodes %XX like urllib.parse.unquote, but
// leaves a malformed "%" sequence literal instead of erroring, and
// never turns "+" into a space.
func unquoteLenient(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(hexVal(s[i+1])<<4 | hexVal(s[i+2]))
			i += 3
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// unquotePlusLenient is unquoteLenient with "+" decoded as a space,
// like urllib.parse.unquote_plus / parse_qs.
func unquotePlusLenient(s string) string {
	return unquoteLenient(strings.ReplaceAll(s, "+", " "))
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// parseQuery mirrors urllib.parse.parse_qs: keys and values are
// plus-decoded, entries with an empty value are dropped, and the first
// value wins for a repeated key.
func parseQuery(qs string) map[string]string {
	out := map[string]string{}
	if qs == "" {
		return out
	}
	for _, part := range strings.Split(qs, "&") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = unquotePlusLenient(k)
		v = unquotePlusLenient(v)
		if v == "" {
			continue
		}
		if _, exists := out[k]; !exists {
			out[k] = v
		}
	}
	return out
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// splitHostPort splits "host:port", "[v6]:port", "host" or "[v6]" the
// way the script's parse_hostport regex does (greedy host, digits-only
// port), without validating the port. It also strips a trailing
// "/path?query#fragment" first, like parse_hostport.
func splitHostPort(value string) (host, portStr string, hasPort bool, err error) {
	v := value
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = v[:i]
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return "", "", false, fmt.Errorf("cannot parse host:port from %q", value)
	}
	if strings.HasPrefix(v, "[") {
		end := strings.Index(v, "]")
		if end < 0 {
			return "", "", false, fmt.Errorf("cannot parse host:port from %q", value)
		}
		host = v[1:end]
		rest := v[end+1:]
		if rest == "" {
			return host, "", false, nil
		}
		if !strings.HasPrefix(rest, ":") {
			return "", "", false, fmt.Errorf("cannot parse host:port from %q", value)
		}
		return host, rest[1:], true, nil
	}
	if strings.Count(v, ":") == 1 {
		h, p, _ := strings.Cut(v, ":")
		if p == "" {
			return h, "", false, nil
		}
		return h, p, true, nil
	}
	if strings.Count(v, ":") > 1 {
		// Bare IPv6, optionally with a port after the last colon.
		i := strings.LastIndex(v, ":")
		tail, head := v[i+1:], v[:i]
		if isDigits(tail) && head != "" && !strings.HasSuffix(head, ":") {
			return head, tail, true, nil
		}
		return v, "", false, nil
	}
	return v, "", false, nil
}

// parseHostPortStrict mirrors the script's parse_hostport: a port is
// required and must be 1..65535.
func parseHostPortStrict(value string) (string, int, error) {
	host, portStr, hasPort, err := splitHostPort(value)
	if err != nil {
		return "", 0, err
	}
	if host == "" {
		return "", 0, fmt.Errorf("proxy URI missing server host")
	}
	if !hasPort || !isDigits(portStr) {
		return "", 0, fmt.Errorf("cannot parse host:port from %q", value)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("proxy URI port out of range: %s", portStr)
	}
	return host, port, nil
}

// parseHostPortOrDefault mirrors parsed_port: an absent (or zero) port
// falls back to def; a non-numeric or out-of-range port is an error.
func parseHostPortOrDefault(value string, def int) (string, int, error) {
	host, portStr, hasPort, err := splitHostPort(value)
	if err != nil {
		return "", 0, err
	}
	if host == "" {
		return "", 0, fmt.Errorf("proxy URI missing server host")
	}
	if !hasPort || portStr == "" {
		return host, def, nil
	}
	port, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil {
		return "", 0, fmt.Errorf("invalid proxy URI port: %s", portStr)
	}
	if port < 0 || port > 65535 {
		return "", 0, fmt.Errorf("proxy URI port out of range: %s", portStr)
	}
	if port == 0 {
		return host, def, nil
	}
	return host, port, nil
}

// ---------------------------------------------------------------------------
// JSON helpers for the v2rayN vmess form
// ---------------------------------------------------------------------------

// jsonString coerces a JSON value to a string the way the script's
// require_host / field reads tolerate it: strings as-is, integral
// numbers formatted, anything else (including null) is "".
func jsonString(v any) (string, error) {
	switch t := v.(type) {
	case nil:
		return "", nil
	case string:
		return t, nil
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10), nil
		}
		return "", fmt.Errorf("not a string value: %v", v)
	default:
		return "", fmt.Errorf("not a string value: %v", v)
	}
}

func jsonStringOrEmpty(v any) string {
	s, err := jsonString(v)
	if err != nil {
		return ""
	}
	return s
}

// jsonPort mirrors valid_port(data.get("port") or 443): absent, null or
// zero means the default; a numeric string parses like Python int().
func jsonPort(v any, def int) (int, error) {
	if v == nil {
		return def, nil
	}
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return def, nil
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return 0, fmt.Errorf("invalid proxy URI port: %s", t)
		}
		if n == 0 {
			return def, nil
		}
		if n < 1 || n > 65535 {
			return 0, fmt.Errorf("proxy URI port out of range: %s", t)
		}
		return n, nil
	case float64:
		if t == float64(int64(t)) {
			n := int(t)
			if n == 0 {
				return def, nil
			}
			if n < 1 || n > 65535 {
				return 0, fmt.Errorf("proxy URI port out of range: %v", t)
			}
			return n, nil
		}
		return 0, fmt.Errorf("invalid proxy URI port: %v", v)
	default:
		return 0, fmt.Errorf("invalid proxy URI port: %v", v)
	}
}

// jsonInt mirrors int(data.get("aid", 0) or 0).
func jsonInt(v any, def int) (int, error) {
	if v == nil {
		return def, nil
	}
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return def, nil
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return 0, err
		}
		return n, nil
	case float64:
		if t == float64(int64(t)) {
			return int(t), nil
		}
		return 0, fmt.Errorf("not an integer: %v", v)
	default:
		return 0, fmt.Errorf("not an integer: %v", v)
	}
}

// lowerStringify stringifies a JSON value like Python str() and
// lower-cases it (used for the vmess "tls" flag, where true/1/"tls"
// all count).
func lowerStringify(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return strings.ToLower(t)
	case bool:
		if t {
			return "true"
		}
		return "false"
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'g', -1, 64)
	default:
		return strings.ToLower(fmt.Sprint(v))
	}
}
