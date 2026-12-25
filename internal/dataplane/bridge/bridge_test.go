package bridge

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/node"
)

// Fixture keys (deterministic, test-only):
//   - Reality pbk: base64 RawURLEncoding of bytes 0..31 (32 bytes).
//   - SS 2022 key: base64 StdEncoding of bytes 0..31 (32 bytes).
//   - WireGuard keys: base64 StdEncoding of bytes 0..31 (private),
//     32..63 (peer public), 64..95 (pre-shared).

const (
	realityPBK = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	ss2022Key  = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	wgPrivKey  = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	wgPubKey   = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="
	wgPSK      = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8="

	uuid1 = "11111111-2222-3333-4444-555555555555"
	uuid6 = "66666666-6666-6666-6666-666666666666"
	uuidC = "cccccccc-cccc-cccc-cccc-cccccccccccc"
)

// checkJSON marshals got, decodes both sides as generic JSON and
// requires deep equality, so key order and int/float spelling do
// not matter but every field and value does.
func checkJSON(t *testing.T, got any, want string) {
	t.Helper()
	gotBytes, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal got: %v", err)
	}
	var gotDecoded, wantDecoded any
	if err := json.Unmarshal(gotBytes, &gotDecoded); err != nil {
		t.Fatalf("decode got JSON %s: %v", gotBytes, err)
	}
	if err := json.Unmarshal([]byte(want), &wantDecoded); err != nil {
		t.Fatalf("decode want JSON: %v", err)
	}
	if !reflect.DeepEqual(gotDecoded, wantDecoded) {
		t.Errorf("JSON mismatch.\n got: %s\nwant: %s", gotBytes, want)
	}
}

func TestGoldenOutbounds(t *testing.T) {
	t.Setenv("PGW_USER", "")
	t.Setenv("PGW_PASS", "")
	t.Setenv("PGW_REMOTE_DNS", "")

	cases := []struct {
		name string
		tag  string
		raw  string
		want string // expected outbound JSON
	}{
		{
			name: "ss aes-256-gcm, no network key (default TCP+UDP)",
			tag:  "ss",
			raw:  "ss://aes-256-gcm:password123@example.com:8388#SS",
			want: `{"name":"ss","type":"ss","server":"example.com","port":8388,"udp":true,"cipher":"aes-256-gcm","password":"password123"}`,
		},
		{
			name: "ss 2022-blake3-aes-256-gcm, 32-byte base64 key passed through",
			tag:  "ss22",
			raw:  "ss://2022-blake3-aes-256-gcm:" + ss2022Key + "@ss.example.com:8388#SS22",
			want: `{"name":"ss22","type":"ss","server":"ss.example.com","port":8388,"udp":true,"cipher":"2022-blake3-aes-256-gcm","password":"` + ss2022Key + `"}`,
		},
		{
			// v2rayN JSON: {"v":"2","ps":"VM-WS","add":"vm.example.com",
			// "port":"443","id":uuid1,"aid":"2","scy":"auto","net":"ws",
			// "type":"none","host":"cdn.example.com","path":"/ray",
			// "tls":"tls","sni":"sni.example.com"}.
			name: "vmess ws tls",
			tag:  "vm",
			raw:  "vmess://eyJ2IjoiMiIsInBzIjoiVk0tV1MiLCJhZGQiOiJ2bS5leGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1NSIsImFpZCI6IjIiLCJzY3kiOiJhdXRvIiwibmV0Ijoid3MiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiJjZG4uZXhhbXBsZS5jb20iLCJwYXRoIjoiL3JheSIsInRscyI6InRscyIsInNuaSI6InNuaS5leGFtcGxlLmNvbSJ9#VM-WS",
			want: `{"name":"vm","type":"vmess","server":"vm.example.com","port":443,"udp":true,"servername":"sni.example.com","tls":true,"network":"ws","ws-opts":{"path":"/ray","headers":{"Host":"cdn.example.com"}},"uuid":"` + uuid1 + `","alterId":2,"cipher":"auto"}`,
		},
		{
			name: "vmess grpc tls, service name from path",
			tag:  "vmgrpc",
			raw:  "vmess://" + "33333333-3333-3333-3333-333333333333" + "@vmx.example.com:8443?security=tls&sni=sni.example.com&type=grpc&serviceName=grpcsvc#VM-GRPC",
			want: `{"name":"vmgrpc","type":"vmess","server":"vmx.example.com","port":8443,"udp":true,"servername":"sni.example.com","tls":true,"network":"grpc","grpc-opts":{"grpc-service-name":"grpcsvc"},"uuid":"33333333-3333-3333-3333-333333333333","alterId":0,"cipher":"auto"}`,
		},
		{
			name: "trojan grpc, insecure, sni falls back to host",
			tag:  "tj",
			raw:  "trojan://pwd@tj.example.com:8443?serviceName=svc&type=grpc#TJ-GRPC",
			want: `{"name":"tj","type":"trojan","server":"tj.example.com","port":8443,"udp":true,"sni":"tj.example.com","network":"grpc","grpc-opts":{"grpc-service-name":"svc"},"password":"pwd"}`,
		},
		{
			name: "trojan ws, allowInsecure",
			tag:  "tjws",
			raw:  "trojan://secret123@trojan.example.com:443?sni=sni.example.com&allowInsecure=1&type=ws&host=ws.example.com&path=%252Ftrojan#TJ-WS",
			want: `{"name":"tjws","type":"trojan","server":"trojan.example.com","port":443,"udp":true,"sni":"sni.example.com","skip-cert-verify":true,"network":"ws","ws-opts":{"path":"/trojan","headers":{"Host":"ws.example.com"}},"password":"secret123"}`,
		},
		{
			name: "vless reality with vision flow",
			tag:  "vl",
			raw:  "vless://" + uuid6 + "@vl.example.com:443?security=reality&pbk=" + realityPBK + "&sid=abcd1234&fp=chrome&sni=sni.example.com&flow=xtls-rprx-vision&type=tcp#VL-Reality",
			want: `{"name":"vl","type":"vless","server":"vl.example.com","port":443,"udp":true,"servername":"sni.example.com","tls":true,"reality-opts":{"public-key":"` + realityPBK + `","short-id":"abcd1234"},"client-fingerprint":"chrome","uuid":"` + uuid6 + `","flow":"xtls-rprx-vision"}`,
		},
		{
			name: "vless reality without fp defaults utls fingerprint to chrome",
			tag:  "vl2",
			raw:  "vless://" + uuid6 + "@vl.example.com:443?security=reality&pbk=" + realityPBK + "&sid=abcd1234&sni=sni.example.com#VL-NoFP",
			want: `{"name":"vl2","type":"vless","server":"vl.example.com","port":443,"udp":true,"servername":"sni.example.com","tls":true,"reality-opts":{"public-key":"` + realityPBK + `","short-id":"abcd1234"},"client-fingerprint":"chrome","uuid":"` + uuid6 + `"}`,
		},
		{
			name: "vless tls ws, no reality, no utls",
			tag:  "vlws",
			raw:  "vless://" + "77777777-7777-7777-7777-777777777777" + "@vl.example.com:443?security=tls&sni=sni.example.com&type=ws&host=ws.example.com&path=/vless#VL-WS",
			want: `{"name":"vlws","type":"vless","server":"vl.example.com","port":443,"udp":true,"servername":"sni.example.com","tls":true,"network":"ws","ws-opts":{"path":"/vless","headers":{"Host":"ws.example.com"}},"uuid":"77777777-7777-7777-7777-777777777777"}`,
		},
		{
			name: "hysteria2 salamander obfs + port hopping",
			tag:  "hy",
			raw:  "hysteria2://pass123@hy.example.com:8443?sni=sni.example.com&insecure=1&obfs=salamander&obfs-password=obfspass&mport=20000-30000#HY2",
			want: `{"name":"hy","type":"hysteria2","server":"hy.example.com","port":8443,"udp":true,"sni":"sni.example.com","skip-cert-verify":true,"obfs-password":"obfspass","obfs":"salamander","ports":"20000-30000","password":"pass123"}`,
		},
		{
			name: "hysteria2 minimal, no obfs, no ports",
			tag:  "hy2",
			raw:  "hy2://pwd@hy2.example.com#HY2-Min",
			want: `{"name":"hy2","type":"hysteria2","server":"hy2.example.com","port":443,"udp":true,"sni":"hy2.example.com","password":"pwd"}`,
		},
		{
			name: "tuic quic relay, bbr, insecure",
			tag:  "tu",
			raw:  "tuic://" + uuidC + "%3Apass123@tuic.example.com:8443?sni=sni.example.com&allow_insecure=1&udp_relay_mode=quic&congestion_control=bbr#TUIC",
			want: `{"name":"tu","type":"tuic","server":"tuic.example.com","port":8443,"udp":true,"sni":"sni.example.com","skip-cert-verify":true,"uuid":"` + uuidC + `","password":"pass123","congestion-controller":"bbr","udp-relay-mode":"quic"}`,
		},
		{
			name: "tuic minimal defaults native/bbr, no password key",
			tag:  "tu2",
			raw:  "tuic://" + "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee" + "@tuic.example.com#TUIC-Min",
			want: `{"name":"tu2","type":"tuic","server":"tuic.example.com","port":443,"udp":true,"sni":"tuic.example.com","uuid":"eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee","congestion-controller":"bbr","udp-relay-mode":"native"}`,
		},
		{
			name: "anytls with sni and insecure",
			tag:  "at",
			raw:  "anytls://secret@any.example.com:8443?sni=sni.example.com&insecure=1#AT",
			want: `{"name":"at","type":"anytls","server":"any.example.com","port":8443,"udp":true,"sni":"sni.example.com","skip-cert-verify":true,"password":"secret"}`,
		},
		{
			name: "socks5 with credentials",
			tag:  "sk",
			raw:  "socks5://user:pass@socks.example.com:1080#SK",
			want: `{"name":"sk","type":"socks5","server":"socks.example.com","port":1080,"udp":true,"username":"user","password":"pass"}`,
		},
		{
			name: "http proxy with credentials, no tls",
			tag:  "ht",
			raw:  "http://user:pass@http.example.com:8080#HTTP",
			want: `{"name":"ht","type":"http","server":"http.example.com","port":8080,"username":"user","password":"pass"}`,
		},
		{
			name: "https proxy, tls on with host as server_name",
			tag:  "hts",
			raw:  "https://user:pass@http.example.com:8443#HTTPS",
			want: `{"name":"hts","type":"http","server":"http.example.com","port":8443,"sni":"http.example.com","tls":true,"username":"user","password":"pass"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := outbounds.FromURI(tc.tag, tc.raw)
			if err != nil {
				t.Fatalf("FromURI(%q) error: %v", tc.raw, err)
			}
			if m.Endpoint != nil {
				t.Fatalf("FromURI(%q) returned an endpoint, want outbound", tc.raw)
			}
			if len(m.Warnings) != 0 {
				t.Errorf("FromURI(%q) warnings = %v, want none", tc.raw, m.Warnings)
			}
			checkJSON(t, m.Outbound, tc.want)
			checkBridge(t, m)
		})
	}
}

func TestGoldenWireGuardEndpoint(t *testing.T) {
	wg := migrate.WireGuardExit{
		Name:                "wg1",
		Address:             "10.6.0.2/32",
		IPv6:                "fd00::2/128",
		PrivateKey:          wgPrivKey,
		Server:              "wg.example.com",
		Port:                51820,
		PublicKey:           wgPubKey,
		PresharedKey:        wgPSK,
		AllowedIPs:          []string{"0.0.0.0/0", "::/0"},
		MTU:                 1400,
		PersistentKeepalive: 15,
	}
	m, err := outbounds.FromWireGuard("wg1", wg)
	if err != nil {
		t.Fatalf("FromWireGuard error: %v", err)
	}
	if m.Outbound != nil {
		t.Fatal("WireGuard must map to an endpoint, not an outbound")
	}
	checkJSON(t, m.Endpoint, `{"type":"wireguard","name":"wg1","udp":true,"ip":"10.6.0.2/32","ipv6":"fd00::2/128","private-key":"`+wgPrivKey+`","peers":[{"server":"wg.example.com","port":51820,"public-key":"`+wgPubKey+`","pre-shared-key":"`+wgPSK+`","allowed-ips":["0.0.0.0/0","::/0"]}],"persistent-keepalive":15,"mtu":1400}`)
	checkBridge(t, m)
}

func TestWireGuardDefaults(t *testing.T) {
	// AllowedIPs empty -> the mihomo wg_to_proxy default 0.0.0.0/0;
	// no MTU / keepalive / PSK -> those keys are omitted; a bare IP
	// address is widened to a /32 CIDR.
	wg := migrate.WireGuardExit{
		Name:       "wg2",
		Address:    "10.6.0.3",
		PrivateKey: wgPrivKey,
		Server:     "wg.example.com",
		Port:       51820,
		PublicKey:  wgPubKey,
	}
	m, err := outbounds.FromWireGuard("wg2", wg)
	if err != nil {
		t.Fatalf("FromWireGuard error: %v", err)
	}
	checkJSON(t, m.Endpoint, `{"type":"wireguard","name":"wg2","udp":true,"ip":"10.6.0.3/32","private-key":"`+wgPrivKey+`","peers":[{"server":"wg.example.com","port":51820,"public-key":"`+wgPubKey+`","allowed-ips":["0.0.0.0/0"]}]}`)
	checkBridge(t, m)
}

func TestDirectAndBlock(t *testing.T) {
	checkJSON(t, outbounds.Direct("direct"), `{"type":"direct","name":"direct"}`)
	checkJSON(t, outbounds.Block("block"), `{"type":"reject","name":"block"}`)
}

func TestFromExit(t *testing.T) {
	t.Setenv("PGW_USER", "")
	t.Setenv("PGW_PASS", "")
	t.Setenv("PGW_REMOTE_DNS", "")

	// URI exit.
	p, err := node.Parse("ss://aes-256-gcm:pass@example.com:8388#SS")
	if err != nil {
		t.Fatalf("node.Parse ss: %v", err)
	}
	m, err := outbounds.FromExit("e1", egress.ExitFromParsed("e1", p))
	if err != nil {
		t.Fatalf("FromExit ss: %v", err)
	}
	if m.Outbound["type"] != "ss" {
		t.Errorf("type = %v, want ss", m.Outbound["type"])
	}
	// Direct exit needs no Parsed.
	m, err = outbounds.FromExit("local", &egress.Exit{Name: "local", Type: egress.TypeDirect})
	if err != nil {
		t.Fatalf("FromExit direct: %v", err)
	}
	checkJSON(t, m.Outbound, `{"type":"direct","name":"local"}`)
	// WireGuard exit.
	wg := migrate.WireGuardExit{Name: "wg1", Address: "10.6.0.2/32", PrivateKey: wgPrivKey, Server: "wg.example.com", Port: 51820, PublicKey: wgPubKey}
	m, err = outbounds.FromExit("wg1", egress.ExitFromWireGuard(wg))
	if err != nil {
		t.Fatalf("FromExit wireguard: %v", err)
	}
	if m.Endpoint["type"] != "wireguard" {
		t.Errorf("type = %v, want wireguard endpoint", m.Endpoint["type"])
	}
	// Router is not a Mihomo proxy.
	if _, err := outbounds.FromExit("smart", &egress.Exit{Name: "smart", Type: egress.TypeRouter}); err == nil {
		t.Error("FromExit router accepted, want error")
	}
}

func TestMappingErrors(t *testing.T) {
	t.Setenv("PGW_USER", "")
	t.Setenv("PGW_PASS", "")
	t.Setenv("PGW_REMOTE_DNS", "")

	cases := []struct {
		name string
		raw  string
		want string // substring of the error
	}{
		{
			// Valid base64, but 16 bytes where the 256-gcm method
			// needs 32.
			name: "ss 2022 with a short key, not a fixed-length key",
			raw:  "ss://2022-blake3-aes-256-gcm:AAECAwQFBgcICQoLDA0ODw==@ss.example.com:8388#SS22",
			want: "32-byte base64 key, got 16 bytes",
		},
		{
			name: "ss 2022 with a non-base64 password",
			raw:  "ss://2022-blake3-aes-128-gcm:not!base64!!@ss.example.com:8388#SS22",
			want: "is not base64",
		},
		{
			// pbk "PUBKEY123456" is not 32 bytes once decoded.
			name: "vless reality public key is not 32 bytes",
			raw:  "vless://" + uuid6 + "@vl.example.com:443?security=reality&pbk=PUBKEY123456&sid=abcd1234&sni=sni.example.com#VL",
			want: "public_key must decode to 32 bytes",
		},
		{
			name: "vless reality short_id is not hex",
			raw:  "vless://" + uuid6 + "@vl.example.com:443?security=reality&pbk=" + realityPBK + "&sid=zzzz&sni=sni.example.com#VL",
			want: "short_id",
		},
		{
			name: "vless reality short_id longer than 8 bytes",
			raw:  "vless://" + uuid6 + "@vl.example.com:443?security=reality&pbk=" + realityPBK + "&sid=00112233445566778899&sni=sni.example.com#VL",
			want: "at most 8 bytes",
		},

		{
			name: "hysteria2 unknown obfs is rejected",
			raw:  "hysteria2://pwd@hy.example.com:443?obfs=weird#HY",
			want: "unsupported obfs type",
		},
		{
			name: "hysteria2 reversed mport range is rejected",
			raw:  "hysteria2://pwd@hy.example.com:443?mport=30000-20000#HY",
			want: "reversed",
		},
		{
			name: "hysteria2 non-numeric mport is rejected",
			raw:  "hysteria2://pwd@hy.example.com:443?mport=abc-def#HY",
			want: "invalid port",
		},
		{
			name: "vless unknown flow is rejected",
			raw:  "vless://" + uuid6 + "@vl.example.com:443?flow=bogus#VL",
			want: "unsupported flow",
		},
		{
			// vmess security comes from the scy parameter, not
			// from "security" (that one only toggles TLS).
			name: "vmess unknown security is rejected",
			raw:  "vmess://" + uuid6 + "@vm.example.com:443?scy=bogus#VM",
			want: "unsupported security",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := outbounds.FromURI("x", tc.raw); err == nil {
				t.Fatalf("FromURI(%q) accepted, want error containing %q", tc.raw, tc.want)
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("FromURI(%q) error = %v, want substring %q", tc.raw, err, tc.want)
			}
		})
	}

	t.Run("wireguard key is not a 32-byte base64 key", func(t *testing.T) {
		wg := migrate.WireGuardExit{Name: "wg", Address: "10.6.0.2/32", PrivateKey: "not-a-key", Server: "wg.example.com", Port: 51820, PublicKey: wgPubKey}
		if _, err := outbounds.FromWireGuard("wg", wg); err == nil {
			t.Error("FromWireGuard accepted a bad private key, want error")
		}
	})
	t.Run("empty tag is rejected", func(t *testing.T) {
		if _, err := outbounds.FromURI("", "ss://aes-256-gcm:pass@example.com:8388#SS"); err == nil {
			t.Error("FromURI with empty tag accepted, want error")
		}
	})
}

func TestBridgeConfigErrors(t *testing.T) {
	for _, m := range []outbounds.Mapped{{}, {Outbound: outbounds.Direct("other")}, {Outbound: outbounds.Direct("x"), Endpoint: outbounds.Endpoint{"name": "x"}}} {
		if _, err := Config("x", m, 1080); err == nil {
			t.Error("accepted invalid mapping")
		}
	}

	for _, port := range []int{0, -1, 65536, 70000} {
		if _, err := Config("x", outbounds.Mapped{Outbound: outbounds.Direct("x")}, port); err == nil {
			t.Errorf("Config port %d accepted, want error", port)
		}
	}
	if _, err := Config("", outbounds.Mapped{Outbound: outbounds.Direct("")}, 11080); err == nil {
		t.Error("Config with empty tag accepted, want error")
	}
	if _, _, err := ConfigForURI("x", "not-a-uri", 11080); err == nil {
		t.Error("ConfigForURI with a bad URI accepted, want error")
	}
}

func TestExtraProxies(t *testing.T) {
	for _, p := range []outbounds.Outbound{outbounds.Direct("DIRECT"), outbounds.Block("bad,REJECT\nexternal-controller: :9090")} {
		checkBridge(t, outbounds.Mapped{Outbound: p})
	}
	for _, uri := range []string{"vless://" + uuid1 + "@node.example?security=tls&type=h2&path=/stream&host=edge.example", "hy2://secret@node.example?obfs=gecko&obfs-password=x&mport=4000-4010,5050", "socks5h://user:pass@node.example:1080"} {
		m, err := outbounds.FromURI("node", uri)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(uri, "socks5h:") && len(m.Warnings) == 0 {
			t.Fatal("missing UDP resolution warning")
		}
		if strings.HasPrefix(uri, "hy2:") && (m.Outbound["ports"] != "4000-4010,5050" || m.Outbound["obfs"] != "gecko" || m.Outbound["obfs-password"] != "x") {
			t.Fatal("lost obfs or hopping settings")
		}
		if strings.HasPrefix(uri, "vless:") {
			if m.Outbound["network"] != "h2" {
				t.Fatal("missing h2 transport")
			}
			checkJSON(t, m.Outbound["h2-opts"], `{"path":"/stream","host":["edge.example"]}`)
		}
		checkBridge(t, m)
	}
	for _, network := range []string{"quic", "httpupgrade", "unknown", "h2"} {
		if _, err := outbounds.FromURI("bad", "trojan://pwd@node.example:443?type="+network); err == nil {
			t.Fatalf("silent downgrade of %q", network)
		}
	}
}

func checkBridge(t *testing.T, m outbounds.Mapped) {
	t.Helper()
	tag := m.Tag()
	raw, err := Config(tag, m, 1080)
	if err != nil {
		t.Fatal(err)
	}
	if tag != m.Tag() {
		t.Fatal("Config mutated mapping")
	}
	var c map[string]any
	if err = json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if c["socks-port"] != float64(1080) || c["bind-address"] != "127.0.0.1" || c["allow-lan"] != false || c["mode"] != "rule" || c["log-level"] != "warning" {
		t.Fatalf("bad bridge: %s", raw)
	}
	for _, key := range []string{"external-controller", "tun", "listeners", "inbounds", "outbounds", "endpoints", "proxy-groups", "route", "rule-providers"} {
		if _, ok := c[key]; ok {
			t.Errorf("unexpected %s", key)
		}
	}
	proxies := c["proxies"].([]any)
	if len(proxies) != 1 {
		t.Fatal("not a single proxy")
	}
	name := proxies[0].(map[string]any)["name"].(string)
	if strings.ContainsAny(name, ",\r\n") {
		t.Fatal("unsafe proxy name")
	}
	rules := c["rules"].([]any)
	if len(rules) != 14 || !reflect.DeepEqual(rules[12:], []any{"MATCH," + name, "MATCH,REJECT"}) {
		t.Fatal("not fail-closed")
	}
	for i, prefix := range strings.Fields("0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4 ::1/128 fc00::/7 fe80::/10") {
		kind := "IP-CIDR"
		if strings.Contains(prefix, ":") {
			kind = "IP-CIDR6"
		}
		if rules[i] != kind+","+prefix+",REJECT,no-resolve" {
			t.Fatalf("unexpected rule %d: %v", i, rules[i])
		}
	}
	t.Run("MihomoCheck", func(t *testing.T) {
		bin := os.Getenv("MIHOMO_BIN")
		if bin == "" {
			bin, _ = exec.LookPath("mihomo")
		}
		if bin == "" {
			t.Skip("set MIHOMO_BIN to Mihomo v1.19.35")
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "config.yaml")
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if b, err := exec.CommandContext(ctx, bin, "-t", "-d", dir, "-f", path).CombinedOutput(); err != nil {
			t.Fatalf("mihomo -t: %v: %s", err, b)
		}
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			switch filepath.Ext(f.Name()) {
			case ".dat", ".mmdb", ".metadb":
				t.Errorf("unexpected Geo data: %s", f.Name())
			}
		}
	})
}
