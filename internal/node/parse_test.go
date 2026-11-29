package node

import (
	"slices"
	"testing"
)

// Golden tests for Parse. Every expected value below was derived by hand
// from reading lib/mihomo-exit-config.py (never by running it): each case
// states what the script would put into the mihomo proxy object for the
// same URI (plus the fields the script drops but the data plane needs,
// such as hysteria2 mport and the raw transport name).
//
// Fixture base64 payloads (standard base64url, padding stripped):
//   - ss legacy whole payload: base64("aes-128-gcm:secret@192.168.1.1:8389")
//   - ss base64 userinfo: base64("chacha20-ietf-poly1305:p@ss:word")
//   - vmess v2rayN JSON payloads: base64 of the JSON shown in the case name
//   - vmess Shadowrocket: base64("aes-128-gcm:55555555-...@sh.example.com:443?tls=1&sni=sh.example.com")

const (
	uuid1 = "11111111-2222-3333-4444-555555555555"
	uuid2 = "22222222-2222-3333-4444-555555555555"
	uuid3 = "33333333-3333-3333-3333-333333333333"
	uuid4 = "44444444-4444-4444-4444-444444444444"
	uuid5 = "55555555-5555-5555-5555-555555555555"
	uuid6 = "66666666-6666-6666-6666-666666666666"
	uuid7 = "77777777-7777-7777-7777-777777777777"
	uuid8 = "88888888-8888-8888-8888-888888888888"
	uuid9 = "99999999-9999-9999-9999-999999999999"
	uuidA = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	uuidB = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	uuidC = "cccccccc-cccc-cccc-cccc-cccccccccccc"
	uuidD = "dddddddd-dddd-dddd-dddd-dddddddddddd"
	uuidE = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
)

type wantParsed struct {
	Type, Scheme, Name, Server, Addr, DisplayName string
	Port                                          int
	Username, Password, UUID, Cipher              string
	AlterID                                       int
	TLS                                           bool
	ServerName                                    string
	SkipCertVerify                                bool
	UDP                                           bool
	Network, Transport, WSPath, WSHost            string
	GRPCServiceName, H2Path                       string
	H2Hosts                                       []string
	Flow                                          string
	Reality                                       bool
	RealityPublicKey, RealityShortID, Fingerprint string
	Obfs, ObfsPassword, PortHopping               string
	UDPRelayMode, CongestionController            string
	RemoteDNS                                     bool
}

func checkParsed(t *testing.T, raw string, got *Parsed, want wantParsed) {
	t.Helper()
	if got.URI != raw {
		t.Errorf("URI = %q, want %q", got.URI, raw)
	}
	if got.Type != want.Type {
		t.Errorf("Type = %q, want %q", got.Type, want.Type)
	}
	if got.Scheme != want.Scheme {
		t.Errorf("Scheme = %q, want %q", got.Scheme, want.Scheme)
	}
	if got.Name != want.Name {
		t.Errorf("Name = %q, want %q", got.Name, want.Name)
	}
	if got.Server != want.Server {
		t.Errorf("Server = %q, want %q", got.Server, want.Server)
	}
	if got.Addr != want.Addr {
		t.Errorf("Addr = %q, want %q", got.Addr, want.Addr)
	}
	if got.DisplayName != want.DisplayName {
		t.Errorf("DisplayName = %q, want %q", got.DisplayName, want.DisplayName)
	}
	if got.Port != want.Port {
		t.Errorf("Port = %d, want %d", got.Port, want.Port)
	}
	if got.Username != want.Username {
		t.Errorf("Username = %q, want %q", got.Username, want.Username)
	}
	if got.Password != want.Password {
		t.Errorf("Password = %q, want %q", got.Password, want.Password)
	}
	if got.UUID != want.UUID {
		t.Errorf("UUID = %q, want %q", got.UUID, want.UUID)
	}
	if got.Cipher != want.Cipher {
		t.Errorf("Cipher = %q, want %q", got.Cipher, want.Cipher)
	}
	if got.AlterID != want.AlterID {
		t.Errorf("AlterID = %d, want %d", got.AlterID, want.AlterID)
	}
	if got.TLS != want.TLS {
		t.Errorf("TLS = %v, want %v", got.TLS, want.TLS)
	}
	if got.ServerName != want.ServerName {
		t.Errorf("ServerName = %q, want %q", got.ServerName, want.ServerName)
	}
	if got.SkipCertVerify != want.SkipCertVerify {
		t.Errorf("SkipCertVerify = %v, want %v", got.SkipCertVerify, want.SkipCertVerify)
	}
	if got.UDP != want.UDP {
		t.Errorf("UDP = %v, want %v", got.UDP, want.UDP)
	}
	if got.Network != want.Network {
		t.Errorf("Network = %q, want %q", got.Network, want.Network)
	}
	if got.Transport != want.Transport {
		t.Errorf("Transport = %q, want %q", got.Transport, want.Transport)
	}
	if got.WSPath != want.WSPath {
		t.Errorf("WSPath = %q, want %q", got.WSPath, want.WSPath)
	}
	if got.WSHost != want.WSHost {
		t.Errorf("WSHost = %q, want %q", got.WSHost, want.WSHost)
	}
	if got.GRPCServiceName != want.GRPCServiceName {
		t.Errorf("GRPCServiceName = %q, want %q", got.GRPCServiceName, want.GRPCServiceName)
	}
	if got.H2Path != want.H2Path {
		t.Errorf("H2Path = %q, want %q", got.H2Path, want.H2Path)
	}
	if !slices.Equal(got.H2Hosts, want.H2Hosts) {
		t.Errorf("H2Hosts = %q, want %q", got.H2Hosts, want.H2Hosts)
	}
	if got.Flow != want.Flow {
		t.Errorf("Flow = %q, want %q", got.Flow, want.Flow)
	}
	if got.Reality != want.Reality {
		t.Errorf("Reality = %v, want %v", got.Reality, want.Reality)
	}
	if got.RealityPublicKey != want.RealityPublicKey {
		t.Errorf("RealityPublicKey = %q, want %q", got.RealityPublicKey, want.RealityPublicKey)
	}
	if got.RealityShortID != want.RealityShortID {
		t.Errorf("RealityShortID = %q, want %q", got.RealityShortID, want.RealityShortID)
	}
	if got.Fingerprint != want.Fingerprint {
		t.Errorf("Fingerprint = %q, want %q", got.Fingerprint, want.Fingerprint)
	}
	if got.Obfs != want.Obfs {
		t.Errorf("Obfs = %q, want %q", got.Obfs, want.Obfs)
	}
	if got.ObfsPassword != want.ObfsPassword {
		t.Errorf("ObfsPassword = %q, want %q", got.ObfsPassword, want.ObfsPassword)
	}
	if got.PortHopping != want.PortHopping {
		t.Errorf("PortHopping = %q, want %q", got.PortHopping, want.PortHopping)
	}
	if got.UDPRelayMode != want.UDPRelayMode {
		t.Errorf("UDPRelayMode = %q, want %q", got.UDPRelayMode, want.UDPRelayMode)
	}
	if got.CongestionController != want.CongestionController {
		t.Errorf("CongestionController = %q, want %q", got.CongestionController, want.CongestionController)
	}
	if got.RemoteDNS != want.RemoteDNS {
		t.Errorf("RemoteDNS = %v, want %v", got.RemoteDNS, want.RemoteDNS)
	}
}

func TestParseURI(t *testing.T) {
	// Isolate from ambient PGW_* environment; the override semantics
	// have their own test below.
	t.Setenv("PGW_USER", "")
	t.Setenv("PGW_PASS", "")
	t.Setenv("PGW_REMOTE_DNS", "")

	cases := []struct {
		name string
		raw  string
		want wantParsed
	}{
		// ---- ss:// ----
		{
			name: "ss plaintext userinfo",
			raw:  "ss://aes-256-gcm:password123@example.com:8388#SS-Plain",
			want: wantParsed{Type: "ss", Scheme: "ss", Name: "SS-Plain", Server: "example.com", Addr: "example.com:8388", DisplayName: "SS-Plain", Port: 8388, Cipher: "aes-256-gcm", Password: "password123", UDP: true},
		},
		{
			name: "ss whole payload base64 (legacy)",
			raw:  "ss://YWVzLTEyOC1nY206c2VjcmV0QDE5Mi4xNjguMS4xOjgzODk#SS-Legacy",
			want: wantParsed{Type: "ss", Scheme: "ss", Name: "SS-Legacy", Server: "192.168.1.1", Addr: "192.168.1.1:8389", DisplayName: "SS-Legacy", Port: 8389, Cipher: "aes-128-gcm", Password: "secret", UDP: true},
		},
		{
			name: "ss base64 userinfo, password contains @ and :",
			raw:  "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwQHNzOndvcmQ@ss.example.com:8390#SS-B64User",
			want: wantParsed{Type: "ss", Scheme: "ss", Name: "SS-B64User", Server: "ss.example.com", Addr: "ss.example.com:8390", DisplayName: "SS-B64User", Port: 8390, Cipher: "chacha20-ietf-poly1305", Password: "p@ss:word", UDP: true},
		},
		{
			name: "ss plugin query is ignored",
			raw:  "ss://aes-256-gcm:pass@ss.example.com:8388/?plugin=v2ray-plugin%3Btls%3Bhost%3Dexample.com#SS-Plugin",
			want: wantParsed{Type: "ss", Scheme: "ss", Name: "SS-Plugin", Server: "ss.example.com", Addr: "ss.example.com:8388", DisplayName: "SS-Plugin", Port: 8388, Cipher: "aes-256-gcm", Password: "pass", UDP: true},
		},
		{
			name: "ss percent-encoded password is unquoted",
			raw:  "ss://aes-256-gcm:pa%20ss@example.com:8388#SS-Enc",
			want: wantParsed{Type: "ss", Scheme: "ss", Name: "SS-Enc", Server: "example.com", Addr: "example.com:8388", DisplayName: "SS-Enc", Port: 8388, Cipher: "aes-256-gcm", Password: "pa ss", UDP: true},
		},
		{
			name: "ss uppercase scheme",
			raw:  "SS://aes-256-gcm:pass@example.com:8388#SS-Up",
			want: wantParsed{Type: "ss", Scheme: "ss", Name: "SS-Up", Server: "example.com", Addr: "example.com:8388", DisplayName: "SS-Up", Port: 8388, Cipher: "aes-256-gcm", Password: "pass", UDP: true},
		},
		// ---- vmess:// (v2rayN base64 JSON) ----
		{
			// JSON: {"v":"2","ps":"VM-WS","add":"vm.example.com","port":"443",
			// "id":uuid1,"aid":"2","scy":"auto","net":"ws","type":"none",
			// "host":"cdn.example.com","path":"/ray","tls":"tls",
			// "sni":"sni.example.com"} + fragment #VM-WS.
			name: "vmess v2rayN ws tls",
			raw:  "vmess://eyJ2IjoiMiIsInBzIjoiVk0tV1MiLCJhZGQiOiJ2bS5leGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1NSIsImFpZCI6IjIiLCJzY3kiOiJhdXRvIiwibmV0Ijoid3MiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiJjZG4uZXhhbXBsZS5jb20iLCJwYXRoIjoiL3JheSIsInRscyI6InRscyIsInNuaSI6InNuaS5leGFtcGxlLmNvbSJ9#VM-WS",
			want: wantParsed{Type: "vmess", Scheme: "vmess", Name: "VM-WS", Server: "vm.example.com", Addr: "vm.example.com:443", DisplayName: "VM-WS", Port: 443, UUID: uuid1, Cipher: "auto", AlterID: 2, TLS: true, ServerName: "sni.example.com", UDP: true, Network: "ws", Transport: "ws", WSPath: "/ray", WSHost: "cdn.example.com"},
		},
		{
			// JSON: {"add":"10.0.0.1","port":8080,"id":uuid2,"aid":0,"net":"tcp"}.
			name: "vmess v2rayN tcp plain",
			raw:  "vmess://eyJhZGQiOiIxMC4wLjAuMSIsInBvcnQiOjgwODAsImlkIjoiMjIyMjIyMjItMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1IiwiYWlkIjowLCJuZXQiOiJ0Y3AifQ",
			want: wantParsed{Type: "vmess", Scheme: "vmess", Name: "10.0.0.1", Server: "10.0.0.1", Addr: "10.0.0.1:8080", Port: 8080, UUID: uuid2, Cipher: "auto", AlterID: 0, UDP: true, Transport: "tcp"},
		},
		{
			// JSON: {"ps":"VM-GRPC","add":"grpc.example.com","port":443,
			// "id":uuid3,"aid":"1","net":"grpc","path":"grpcsvc","tls":"true"}.
			name: "vmess v2rayN grpc, ps is display name",
			raw:  "vmess://eyJwcyI6IlZNLUdSUEMiLCJhZGQiOiJncnBjLmV4YW1wbGUuY29tIiwicG9ydCI6NDQzLCJpZCI6IjMzMzMzMzMzLTMzMzMtMzMzMy0zMzMzLTMzMzMzMzMzMzMzMyIsImFpZCI6IjEiLCJuZXQiOiJncnBjIiwicGF0aCI6ImdycGNzdmMiLCJ0bHMiOiJ0cnVlIn0",
			want: wantParsed{Type: "vmess", Scheme: "vmess", Name: "grpc.example.com", Server: "grpc.example.com", Addr: "grpc.example.com:443", DisplayName: "VM-GRPC", Port: 443, UUID: uuid3, Cipher: "auto", AlterID: 1, TLS: true, ServerName: "grpc.example.com", UDP: true, Network: "grpc", Transport: "grpc", GRPCServiceName: "grpcsvc"},
		},
		{
			name: "vmess Xray URL form grpc tls",
			raw:  "vmess://" + uuid4 + "@vmx.example.com:8443?security=tls&sni=sni.example.com&type=grpc&serviceName=grpcsvc#VM-Xray",
			want: wantParsed{Type: "vmess", Scheme: "vmess", Name: "VM-Xray", Server: "vmx.example.com", Addr: "vmx.example.com:8443", DisplayName: "VM-Xray", Port: 8443, UUID: uuid4, Cipher: "auto", TLS: true, ServerName: "sni.example.com", UDP: true, Network: "grpc", Transport: "grpc", GRPCServiceName: "grpcsvc"},
		},
		{
			// Inner: "aes-128-gcm:uuid5@sh.example.com:443?tls=1&sni=sh.example.com".
			name: "vmess Shadowrocket base64 inner form",
			raw:  "vmess://YWVzLTEyOC1nY206NTU1NTU1NTUtNTU1NS01NTU1LTU1NTUtNTU1NTU1NTU1NTU1QHNoLmV4YW1wbGUuY29tOjQ0Mz90bHM9MSZzbmk9c2guZXhhbXBsZS5jb20#VM-SR",
			want: wantParsed{Type: "vmess", Scheme: "vmess", Name: "VM-SR", Server: "sh.example.com", Addr: "sh.example.com:443", DisplayName: "VM-SR", Port: 443, UUID: uuid5, Cipher: "aes-128-gcm", TLS: true, ServerName: "sh.example.com", UDP: true, Transport: "tcp"},
		},
		// ---- trojan:// ----
		{
			name: "trojan ws, allowInsecure, double-decoded path",
			raw:  "trojan://secret123@trojan.example.com:443?sni=sni.example.com&allowInsecure=1&type=ws&host=ws.example.com&path=%252Ftrojan#TJ-WS",
			want: wantParsed{Type: "trojan", Scheme: "trojan", Name: "TJ-WS", Server: "trojan.example.com", Addr: "trojan.example.com:443", DisplayName: "TJ-WS", Port: 443, Password: "secret123", TLS: true, ServerName: "sni.example.com", SkipCertVerify: true, UDP: true, Network: "ws", Transport: "ws", WSPath: "/trojan", WSHost: "ws.example.com"},
		},
		{
			name: "trojan grpc, sni falls back to host",
			raw:  "trojan://pwd@tj.example.com:8443?serviceName=svc&type=grpc#TJ-GRPC",
			want: wantParsed{Type: "trojan", Scheme: "trojan", Name: "TJ-GRPC", Server: "tj.example.com", Addr: "tj.example.com:8443", DisplayName: "TJ-GRPC", Port: 8443, Password: "pwd", TLS: true, ServerName: "tj.example.com", UDP: true, Network: "grpc", Transport: "grpc", GRPCServiceName: "svc"},
		},
		{
			name: "trojan defaults to port 443",
			raw:  "trojan://pwd@tj.example.com#TJ-Def",
			want: wantParsed{Type: "trojan", Scheme: "trojan", Name: "TJ-Def", Server: "tj.example.com", Addr: "tj.example.com:443", DisplayName: "TJ-Def", Port: 443, Password: "pwd", TLS: true, ServerName: "tj.example.com", UDP: true, Transport: "tcp"},
		},
		{
			name: "trojan h2",
			raw:  "trojan://pwd@tj.example.com:443?type=h2&host=h.example.com&path=/h2#TJ-H2",
			want: wantParsed{Type: "trojan", Scheme: "trojan", Name: "TJ-H2", Server: "tj.example.com", Addr: "tj.example.com:443", DisplayName: "TJ-H2", Port: 443, Password: "pwd", TLS: true, ServerName: "tj.example.com", UDP: true, Network: "h2", Transport: "h2", H2Path: "/h2", H2Hosts: []string{"h.example.com"}},
		},
		// ---- vless:// ----
		{
			name: "vless reality full params",
			raw:  "vless://" + uuid6 + "@vl.example.com:443?security=reality&pbk=PUBKEY123456&sid=abcd1234&fp=chrome&sni=sni.example.com&flow=xtls-rprx-vision&type=tcp#VL-Reality",
			want: wantParsed{Type: "vless", Scheme: "vless", Name: "VL-Reality", Server: "vl.example.com", Addr: "vl.example.com:443", DisplayName: "VL-Reality", Port: 443, UUID: uuid6, TLS: true, ServerName: "sni.example.com", UDP: true, Transport: "tcp", Flow: "xtls-rprx-vision", Reality: true, RealityPublicKey: "PUBKEY123456", RealityShortID: "abcd1234", Fingerprint: "chrome"},
		},
		{
			name: "vless reality without fp defaults fingerprint to chrome",
			raw:  "vless://" + uuidB + "@vl.example.com:443?security=reality&pbk=PUBKEY2&sid=s1&sni=sni.example.com#VL-RealityNoFP",
			want: wantParsed{Type: "vless", Scheme: "vless", Name: "VL-RealityNoFP", Server: "vl.example.com", Addr: "vl.example.com:443", DisplayName: "VL-RealityNoFP", Port: 443, UUID: uuidB, TLS: true, ServerName: "sni.example.com", UDP: true, Transport: "tcp", Reality: true, RealityPublicKey: "PUBKEY2", RealityShortID: "s1", Fingerprint: "chrome"},
		},
		{
			name: "vless tls ws",
			raw:  "vless://" + uuid7 + "@vl.example.com:443?security=tls&sni=sni.example.com&type=ws&host=ws.example.com&path=/vless#VL-WS",
			want: wantParsed{Type: "vless", Scheme: "vless", Name: "VL-WS", Server: "vl.example.com", Addr: "vl.example.com:443", DisplayName: "VL-WS", Port: 443, UUID: uuid7, TLS: true, ServerName: "sni.example.com", UDP: true, Network: "ws", Transport: "ws", WSPath: "/vless", WSHost: "ws.example.com"},
		},
		{
			name: "vless security none sets no tls",
			raw:  "vless://" + uuid8 + "@vl.example.com:443?security=none#VL-None",
			want: wantParsed{Type: "vless", Scheme: "vless", Name: "VL-None", Server: "vl.example.com", Addr: "vl.example.com:443", DisplayName: "VL-None", Port: 443, UUID: uuid8, UDP: true, Transport: "tcp"},
		},
		{
			name: "vless defaults: port 443, security tls, sni host",
			raw:  "vless://" + uuid9 + "@vl.example.com#VL-Def",
			want: wantParsed{Type: "vless", Scheme: "vless", Name: "VL-Def", Server: "vl.example.com", Addr: "vl.example.com:443", DisplayName: "VL-Def", Port: 443, UUID: uuid9, TLS: true, ServerName: "vl.example.com", UDP: true, Transport: "tcp"},
		},
		{
			name: "vless httpupgrade transport is recorded raw, no mihomo network",
			raw:  "vless://" + uuidA + "@vl.example.com:443?security=tls&type=httpupgrade&path=/up#VL-HU",
			want: wantParsed{Type: "vless", Scheme: "vless", Name: "VL-HU", Server: "vl.example.com", Addr: "vl.example.com:443", DisplayName: "VL-HU", Port: 443, UUID: uuidA, TLS: true, ServerName: "vl.example.com", UDP: true, Transport: "httpupgrade"},
		},
		// ---- hysteria2:// / hy2:// ----
		{
			name: "hysteria2 full: salamander obfs, port hopping",
			raw:  "hysteria2://pass123@hy.example.com:8443?sni=sni.example.com&insecure=1&obfs=salamander&obfs-password=obfspass&mport=20000-30000#HY2-Full",
			want: wantParsed{Type: "hysteria2", Scheme: "hysteria2", Name: "HY2-Full", Server: "hy.example.com", Addr: "hy.example.com:8443", DisplayName: "HY2-Full", Port: 8443, Password: "pass123", ServerName: "sni.example.com", SkipCertVerify: true, UDP: true, Transport: "", Obfs: "salamander", ObfsPassword: "obfspass", PortHopping: "20000-30000"},
		},
		{
			name: "hy2 alias normalises to hysteria2",
			raw:  "hy2://pwd@hy2.example.com#HY2-Min",
			want: wantParsed{Type: "hysteria2", Scheme: "hy2", Name: "HY2-Min", Server: "hy2.example.com", Addr: "hy2.example.com:443", DisplayName: "HY2-Min", Port: 443, Password: "pwd", ServerName: "hy2.example.com", UDP: true},
		},
		{
			name: "hysteria2 obfs without password",
			raw:  "hysteria2://pwd@hy.example.com:443?obfs=salamander#HY2-Obfs",
			want: wantParsed{Type: "hysteria2", Scheme: "hysteria2", Name: "HY2-Obfs", Server: "hy.example.com", Addr: "hy.example.com:443", DisplayName: "HY2-Obfs", Port: 443, Password: "pwd", ServerName: "hy.example.com", UDP: true, Obfs: "salamander"},
		},
		{
			name: "hy2 uppercase scheme",
			raw:  "Hy2://pwd@hy2.example.com:443#HY2-Up",
			want: wantParsed{Type: "hysteria2", Scheme: "hy2", Name: "HY2-Up", Server: "hy2.example.com", Addr: "hy2.example.com:443", DisplayName: "HY2-Up", Port: 443, Password: "pwd", ServerName: "hy2.example.com", UDP: true},
		},
		// ---- tuic:// ----
		{
			name: "tuic uuid percent-encoded colon in username",
			raw:  "tuic://" + uuidC + "%3Apass123@tuic.example.com:8443?sni=sni.example.com&allow_insecure=1&udp_relay_mode=quic&congestion_control=bbr#TUIC-Full",
			want: wantParsed{Type: "tuic", Scheme: "tuic", Name: "TUIC-Full", Server: "tuic.example.com", Addr: "tuic.example.com:8443", DisplayName: "TUIC-Full", Port: 8443, UUID: uuidC, Password: "pass123", ServerName: "sni.example.com", SkipCertVerify: true, UDP: true, UDPRelayMode: "quic", CongestionController: "bbr"},
		},
		{
			name: "tuic uuid and password as userinfo parts",
			raw:  "tuic://" + uuidD + ":pass456@tuic.example.com:443#TUIC-PW",
			want: wantParsed{Type: "tuic", Scheme: "tuic", Name: "TUIC-PW", Server: "tuic.example.com", Addr: "tuic.example.com:443", DisplayName: "TUIC-PW", Port: 443, UUID: uuidD, Password: "pass456", ServerName: "tuic.example.com", UDP: true, UDPRelayMode: "native", CongestionController: "bbr"},
		},
		{
			name: "tuic minimal defaults",
			raw:  "tuic://" + uuidE + "@tuic.example.com#TUIC-Min",
			want: wantParsed{Type: "tuic", Scheme: "tuic", Name: "TUIC-Min", Server: "tuic.example.com", Addr: "tuic.example.com:443", DisplayName: "TUIC-Min", Port: 443, UUID: uuidE, ServerName: "tuic.example.com", UDP: true, UDPRelayMode: "native", CongestionController: "bbr"},
		},
		// ---- anytls:// ----
		{
			name: "anytls with sni and insecure",
			raw:  "anytls://secret@any.example.com:8443?sni=sni.example.com&insecure=1#AT-Full",
			want: wantParsed{Type: "anytls", Scheme: "anytls", Name: "AT-Full", Server: "any.example.com", Addr: "any.example.com:8443", DisplayName: "AT-Full", Port: 8443, Password: "secret", ServerName: "sni.example.com", SkipCertVerify: true, UDP: true},
		},
		{
			name: "anytls minimal defaults",
			raw:  "anytls://secret@any.example.com#AT-Min",
			want: wantParsed{Type: "anytls", Scheme: "anytls", Name: "AT-Min", Server: "any.example.com", Addr: "any.example.com:443", DisplayName: "AT-Min", Port: 443, Password: "secret", ServerName: "any.example.com", UDP: true},
		},
		{
			name: "anytls user:pass form takes the username as password",
			raw:  "anytls://user:secret@any.example.com:443#AT-User",
			want: wantParsed{Type: "anytls", Scheme: "anytls", Name: "AT-User", Server: "any.example.com", Addr: "any.example.com:443", DisplayName: "AT-User", Port: 443, Password: "user", ServerName: "any.example.com", UDP: true},
		},
		// ---- socks:// ----
		{
			name: "socks5 with credentials",
			raw:  "socks5://user:pass@socks.example.com:1080#SK-Auth",
			want: wantParsed{Type: "socks5", Scheme: "socks5", Name: "SK-Auth", Server: "socks.example.com", Addr: "socks.example.com:1080", DisplayName: "SK-Auth", Port: 1080, Username: "user", Password: "pass", UDP: true},
		},
		{
			name: "socks5h sets remote DNS",
			raw:  "socks5h://socks.example.com:1080#SKH",
			want: wantParsed{Type: "socks5", Scheme: "socks5h", Name: "SKH", Server: "socks.example.com", Addr: "socks.example.com:1080", DisplayName: "SKH", Port: 1080, UDP: true, RemoteDNS: true},
		},
		{
			name: "socks username only",
			raw:  "socks://user@socks.example.com:1080#SK-User",
			want: wantParsed{Type: "socks5", Scheme: "socks", Name: "SK-User", Server: "socks.example.com", Addr: "socks.example.com:1080", DisplayName: "SK-User", Port: 1080, Username: "user", UDP: true},
		},
		{
			name: "socks5 IPv6 host",
			raw:  "socks5://user:pass@[2001:db8::1]:1080#SK-v6",
			want: wantParsed{Type: "socks5", Scheme: "socks5", Name: "SK-v6", Server: "2001:db8::1", Addr: "[2001:db8::1]:1080", DisplayName: "SK-v6", Port: 1080, Username: "user", Password: "pass", UDP: true},
		},
		// ---- http(s):// ----
		{
			name: "http proxy with credentials",
			raw:  "http://user:pass@http.example.com:8080#HTTP-Auth",
			want: wantParsed{Type: "http", Scheme: "http", Name: "HTTP-Auth", Server: "http.example.com", Addr: "http.example.com:8080", DisplayName: "HTTP-Auth", Port: 8080, Username: "user", Password: "pass"},
		},
		{
			name: "https proxy is type http with tls",
			raw:  "https://http.example.com:8443#HTTPS",
			want: wantParsed{Type: "http", Scheme: "https", Name: "HTTPS", Server: "http.example.com", Addr: "http.example.com:8443", DisplayName: "HTTPS", Port: 8443, TLS: true, ServerName: "http.example.com"},
		},
		{
			name: "http proxy userinfo without port defaults to 80",
			raw:  "http://user@http.example.com#HTTP-User",
			want: wantParsed{Type: "http", Scheme: "http", Name: "HTTP-User", Server: "http.example.com", Addr: "http.example.com:80", DisplayName: "HTTP-User", Port: 80, Username: "user"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.raw)
			if err != nil {
				t.Fatalf("Parse(%q) error: %v", tc.raw, err)
			}
			checkParsed(t, tc.raw, got, tc.want)
		})
	}
}

func TestRejectsUnsupportedURI(t *testing.T) {
	for _, raw := range []string{
		"ftp://example.com",
		"wireguard://key@host.example.com:51820",
		"ss:foo",
		"not-a-uri",
		"",
		"   ",
	} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("Parse(%q) accepted, want error", raw)
		}
	}
}

func TestParseErrors(t *testing.T) {
	t.Setenv("PGW_USER", "")
	t.Setenv("PGW_PASS", "")
	t.Setenv("PGW_REMOTE_DNS", "")

	for _, raw := range []string{
		// ss: port required; legacy payload without "@"/":"; bad port.
		"ss://aes-256-gcm:pass@example.com#SS-NoPort",
		"ss://%%%",
		"ss://dXNlcjpwYXNz@host.example.com:99999#SS-BadPort",
		// vmess: base64 of "hello world" is neither JSON nor a
		// uuid@host form; base64 JSON without a host.
		"vmess://aGVsbG8gd29ybGQ",
		"vmess://eyJpZCI6IjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1NSJ9",
		// trojan / vless / hysteria2 / tuic: missing host, bad port.
		"trojan://pass@:443",
		"vless://" + uuid6 + "@vl.example.com:99999",
		"vless://" + uuid6 + "@vl.example.com:443?security=reality&sni=sni.example.com#VL-NoPBK",
		"hysteria2://pwd@:443",
		"tuic://" + uuidC + "@#TUIC-NoHost",
		"anytls://secret@:443",
		// socks: port required.
		"socks5://socks.example.com#SK-NoPort",
		// http(s): a bare URL is not a proxy URI.
		"http://example.com",
		"https://example.com/some/path",
	} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("Parse(%q) accepted, want error", raw)
		}
	}
}

// TestParseURICompat keeps the original narrow contract working: the
// EgressConfig view carries the normalised type, the bare hostname as
// Server, "host:port" as Addr, and the original URI.
func TestParseURICompat(t *testing.T) {
	t.Setenv("PGW_USER", "")
	t.Setenv("PGW_PASS", "")
	t.Setenv("PGW_REMOTE_DNS", "")

	for _, tc := range []struct {
		raw  string
		typ  string
		name string
		addr string
	}{
		{"socks5://user:pass@example.com:1080#WTT", "socks5", "WTT", "example.com:1080"},
		{"trojan://secret@example.com:443#node", "trojan", "node", "example.com:443"},
		{"vless://id@example.com:443#vless", "vless", "vless", "example.com:443"},
		{"hy2://pwd@hy.example.com:443#hy", "hysteria2", "hy", "hy.example.com:443"},
		{"https://user:pass@http.example.com:8443#web", "http", "web", "http.example.com:8443"},
		{"  ss://aes-256-gcm:pass@example.com:8388#trimmed  ", "ss", "trimmed", "example.com:8388"},
	} {
		cfg, err := ParseURI(tc.raw)
		if err != nil {
			t.Fatalf("ParseURI(%q) error: %v", tc.raw, err)
		}
		if cfg.Type != tc.typ || cfg.Name != tc.name || cfg.Addr != tc.addr {
			t.Errorf("ParseURI(%q) = %#v, want type %q name %q addr %q", tc.raw, cfg, tc.typ, tc.name, tc.addr)
		}
		if cfg.Server != "example.com" && cfg.Server != "hy.example.com" && cfg.Server != "http.example.com" {
			t.Errorf("ParseURI(%q) Server = %q, want bare hostname", tc.raw, cfg.Server)
		}
	}
}

func TestParseEnvOverrides(t *testing.T) {
	t.Setenv("PGW_USER", "envuser")
	t.Setenv("PGW_PASS", "envpass")
	t.Setenv("PGW_REMOTE_DNS", "")

	// PGW_USER / PGW_PASS override socks5 and http credentials,
	// including credentials already present in the URI.
	for _, raw := range []string{
		"socks5://socks.example.com:1080#SK-Env",
		"socks5://uriuser:uripass@socks.example.com:1080#SK-Env2",
		"http://uriuser:uripass@http.example.com:8080#HTTP-Env",
	} {
		got, err := Parse(raw)
		if err != nil {
			t.Fatalf("Parse(%q) error: %v", raw, err)
		}
		if got.Username != "envuser" || got.Password != "envpass" {
			t.Errorf("Parse(%q) credentials = %q/%q, want envuser/envpass", raw, got.Username, got.Password)
		}
	}

	// ... but not trojan (the script only overrides socks5/http).
	got, err := Parse("trojan://secret@trojan.example.com:443#TJ-Env")
	if err != nil {
		t.Fatal(err)
	}
	if got.Password != "secret" {
		t.Errorf("trojan password = %q, want %q (env must not override)", got.Password, "secret")
	}
}

func TestParseRemoteDNSEnv(t *testing.T) {
	t.Setenv("PGW_USER", "")
	t.Setenv("PGW_PASS", "")

	t.Run("PGW_REMOTE_DNS=1 sets RemoteDNS", func(t *testing.T) {
		t.Setenv("PGW_REMOTE_DNS", "1")
		got, err := Parse("socks5://socks.example.com:1080#SK-RD")
		if err != nil {
			t.Fatal(err)
		}
		if !got.RemoteDNS {
			t.Error("RemoteDNS = false, want true")
		}
	})
	t.Run("PGW_REMOTE_DNS=0 leaves RemoteDNS false", func(t *testing.T) {
		t.Setenv("PGW_REMOTE_DNS", "0")
		got, err := Parse("socks5://socks.example.com:1080#SK-RD")
		if err != nil {
			t.Fatal(err)
		}
		if got.RemoteDNS {
			t.Error("RemoteDNS = true, want false")
		}
	})
}
