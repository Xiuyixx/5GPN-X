package bridge

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/node"
)

// Golden tests: URI -> sing-box outbound JSON, compared field by
// field against the values DATAPLANE_SPIKE.md §2 says pass
// `sing-box check` on sing-box 1.14.7. The expected JSON below was
// derived by hand from the spike's mapping table (§2, §2.1, §2.2),
// not copied from a generated config; TestSingBoxCheck then runs
// the real `sing-box check` over bridge configs built from the same
// mappings, so a golden that drifted from what check accepts would
// fail there too.
//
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

func hasWarning(warnings []string, substr string) bool {
	for _, w := range warnings {
		if strings.Contains(w, substr) {
			return true
		}
	}
	return false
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
			want: `{"type":"shadowsocks","tag":"ss","server":"example.com","server_port":8388,"method":"aes-256-gcm","password":"password123"}`,
		},
		{
			name: "ss 2022-blake3-aes-256-gcm, 32-byte base64 key passed through",
			tag:  "ss22",
			raw:  "ss://2022-blake3-aes-256-gcm:" + ss2022Key + "@ss.example.com:8388#SS22",
			want: `{"type":"shadowsocks","tag":"ss22","server":"ss.example.com","server_port":8388,"method":"2022-blake3-aes-256-gcm","password":"` + ss2022Key + `"}`,
		},
		{
			// v2rayN JSON: {"v":"2","ps":"VM-WS","add":"vm.example.com",
			// "port":"443","id":uuid1,"aid":"2","scy":"auto","net":"ws",
			// "type":"none","host":"cdn.example.com","path":"/ray",
			// "tls":"tls","sni":"sni.example.com"}.
			name: "vmess ws tls",
			tag:  "vm",
			raw:  "vmess://eyJ2IjoiMiIsInBzIjoiVk0tV1MiLCJhZGQiOiJ2bS5leGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1NSIsImFpZCI6IjIiLCJzY3kiOiJhdXRvIiwibmV0Ijoid3MiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiJjZG4uZXhhbXBsZS5jb20iLCJwYXRoIjoiL3JheSIsInRscyI6InRscyIsInNuaSI6InNuaS5leGFtcGxlLmNvbSJ9#VM-WS",
			want: `{"type":"vmess","tag":"vm","server":"vm.example.com","server_port":443,"uuid":"` + uuid1 + `","alter_id":2,"security":"auto","tls":{"enabled":true,"server_name":"sni.example.com"},"transport":{"type":"ws","path":"/ray","headers":{"Host":"cdn.example.com"}}}`,
		},
		{
			name: "vmess grpc tls, service name from path",
			tag:  "vmgrpc",
			raw:  "vmess://" + "33333333-3333-3333-3333-333333333333" + "@vmx.example.com:8443?security=tls&sni=sni.example.com&type=grpc&serviceName=grpcsvc#VM-GRPC",
			want: `{"type":"vmess","tag":"vmgrpc","server":"vmx.example.com","server_port":8443,"uuid":"33333333-3333-3333-3333-333333333333","alter_id":0,"security":"auto","tls":{"enabled":true,"server_name":"sni.example.com"},"transport":{"type":"grpc","service_name":"grpcsvc"}}`,
		},
		{
			name: "trojan grpc, insecure, sni falls back to host",
			tag:  "tj",
			raw:  "trojan://pwd@tj.example.com:8443?serviceName=svc&type=grpc#TJ-GRPC",
			want: `{"type":"trojan","tag":"tj","server":"tj.example.com","server_port":8443,"password":"pwd","tls":{"enabled":true,"server_name":"tj.example.com"},"transport":{"type":"grpc","service_name":"svc"}}`,
		},
		{
			name: "trojan ws, allowInsecure",
			tag:  "tjws",
			raw:  "trojan://secret123@trojan.example.com:443?sni=sni.example.com&allowInsecure=1&type=ws&host=ws.example.com&path=%252Ftrojan#TJ-WS",
			want: `{"type":"trojan","tag":"tjws","server":"trojan.example.com","server_port":443,"password":"secret123","tls":{"enabled":true,"server_name":"sni.example.com","insecure":true},"transport":{"type":"ws","path":"/trojan","headers":{"Host":"ws.example.com"}}}`,
		},
		{
			// Reality: pbk is a real 32-byte RawURL base64 key, sid is
			// 4-byte hex, fp defaults to chrome. utls MUST be present
			// (spike §2: reality client hard-requires uTLS).
			name: "vless reality with vision flow",
			tag:  "vl",
			raw:  "vless://" + uuid6 + "@vl.example.com:443?security=reality&pbk=" + realityPBK + "&sid=abcd1234&fp=chrome&sni=sni.example.com&flow=xtls-rprx-vision&type=tcp#VL-Reality",
			want: `{"type":"vless","tag":"vl","server":"vl.example.com","server_port":443,"uuid":"` + uuid6 + `","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"sni.example.com","reality":{"enabled":true,"public_key":"` + realityPBK + `","short_id":"abcd1234"},"utls":{"enabled":true,"fingerprint":"chrome"}}}`,
		},
		{
			name: "vless reality without fp defaults utls fingerprint to chrome",
			tag:  "vl2",
			raw:  "vless://" + uuid6 + "@vl.example.com:443?security=reality&pbk=" + realityPBK + "&sid=abcd1234&sni=sni.example.com#VL-NoFP",
			want: `{"type":"vless","tag":"vl2","server":"vl.example.com","server_port":443,"uuid":"` + uuid6 + `","tls":{"enabled":true,"server_name":"sni.example.com","reality":{"enabled":true,"public_key":"` + realityPBK + `","short_id":"abcd1234"},"utls":{"enabled":true,"fingerprint":"chrome"}}}`,
		},
		{
			name: "vless tls ws, no reality, no utls",
			tag:  "vlws",
			raw:  "vless://" + "77777777-7777-7777-7777-777777777777" + "@vl.example.com:443?security=tls&sni=sni.example.com&type=ws&host=ws.example.com&path=/vless#VL-WS",
			want: `{"type":"vless","tag":"vlws","server":"vl.example.com","server_port":443,"uuid":"77777777-7777-7777-7777-777777777777","tls":{"enabled":true,"server_name":"sni.example.com"},"transport":{"type":"ws","path":"/vless","headers":{"Host":"ws.example.com"}}}`,
		},
		{
			// mport "20000-30000" -> server_ports ["20000:30000"]
			// (spike §2.2: "-" fails check with "bad port range").
			name: "hysteria2 salamander obfs + port hopping",
			tag:  "hy",
			raw:  "hysteria2://pass123@hy.example.com:8443?sni=sni.example.com&insecure=1&obfs=salamander&obfs-password=obfspass&mport=20000-30000#HY2",
			want: `{"type":"hysteria2","tag":"hy","server":"hy.example.com","server_port":8443,"password":"pass123","server_ports":["20000:30000"],"obfs":{"type":"salamander","password":"obfspass"},"tls":{"enabled":true,"server_name":"sni.example.com","insecure":true}}`,
		},
		{
			name: "hysteria2 minimal, no obfs, no server_ports",
			tag:  "hy2",
			raw:  "hy2://pwd@hy2.example.com#HY2-Min",
			want: `{"type":"hysteria2","tag":"hy2","server":"hy2.example.com","server_port":443,"password":"pwd","tls":{"enabled":true,"server_name":"hy2.example.com"}}`,
		},
		{
			name: "tuic quic relay, bbr, insecure",
			tag:  "tu",
			raw:  "tuic://" + uuidC + "%3Apass123@tuic.example.com:8443?sni=sni.example.com&allow_insecure=1&udp_relay_mode=quic&congestion_control=bbr#TUIC",
			want: `{"type":"tuic","tag":"tu","server":"tuic.example.com","server_port":8443,"uuid":"` + uuidC + `","password":"pass123","congestion_control":"bbr","udp_relay_mode":"quic","tls":{"enabled":true,"server_name":"sni.example.com","insecure":true}}`,
		},
		{
			name: "tuic minimal defaults native/bbr, no password key",
			tag:  "tu2",
			raw:  "tuic://" + "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee" + "@tuic.example.com#TUIC-Min",
			want: `{"type":"tuic","tag":"tu2","server":"tuic.example.com","server_port":443,"uuid":"eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee","congestion_control":"bbr","udp_relay_mode":"native","tls":{"enabled":true,"server_name":"tuic.example.com"}}`,
		},
		{
			name: "anytls with sni and insecure",
			tag:  "at",
			raw:  "anytls://secret@any.example.com:8443?sni=sni.example.com&insecure=1#AT",
			want: `{"type":"anytls","tag":"at","server":"any.example.com","server_port":8443,"password":"secret","tls":{"enabled":true,"server_name":"sni.example.com","insecure":true}}`,
		},
		{
			name: "socks5 with credentials",
			tag:  "sk",
			raw:  "socks5://user:pass@socks.example.com:1080#SK",
			want: `{"type":"socks","tag":"sk","server":"socks.example.com","server_port":1080,"version":"5","username":"user","password":"pass"}`,
		},
		{
			name: "http proxy with credentials, no tls",
			tag:  "ht",
			raw:  "http://user:pass@http.example.com:8080#HTTP",
			want: `{"type":"http","tag":"ht","server":"http.example.com","server_port":8080,"username":"user","password":"pass"}`,
		},
		{
			name: "https proxy, tls on with host as server_name",
			tag:  "hts",
			raw:  "https://user:pass@http.example.com:8443#HTTPS",
			want: `{"type":"http","tag":"hts","server":"http.example.com","server_port":8443,"username":"user","password":"pass","tls":{"enabled":true,"server_name":"http.example.com"}}`,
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
	checkJSON(t, m.Endpoint, `{"type":"wireguard","tag":"wg1","address":["10.6.0.2/32","fd00::2/128"],"private_key":"`+wgPrivKey+`","peers":[{"address":"wg.example.com","port":51820,"public_key":"`+wgPubKey+`","pre_shared_key":"`+wgPSK+`","allowed_ips":["0.0.0.0/0","::/0"],"persistent_keepalive_interval":15}],"mtu":1400}`)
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
	checkJSON(t, m.Endpoint, `{"type":"wireguard","tag":"wg2","address":["10.6.0.3/32"],"private_key":"`+wgPrivKey+`","peers":[{"address":"wg.example.com","port":51820,"public_key":"`+wgPubKey+`","allowed_ips":["0.0.0.0/0"]}]}`)
}

func TestDirectAndBlock(t *testing.T) {
	checkJSON(t, outbounds.Direct("direct"), `{"type":"direct","tag":"direct"}`)
	checkJSON(t, outbounds.Block("block"), `{"type":"block","tag":"block"}`)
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
	if m.Outbound["type"] != "shadowsocks" {
		t.Errorf("type = %v, want shadowsocks", m.Outbound["type"])
	}
	// Direct exit needs no Parsed.
	m, err = outbounds.FromExit("local", &egress.Exit{Name: "local", Type: egress.TypeDirect})
	if err != nil {
		t.Fatalf("FromExit direct: %v", err)
	}
	checkJSON(t, m.Outbound, `{"type":"direct","tag":"local"}`)
	// WireGuard exit.
	wg := migrate.WireGuardExit{Name: "wg1", Address: "10.6.0.2/32", PrivateKey: wgPrivKey, Server: "wg.example.com", Port: 51820, PublicKey: wgPubKey}
	m, err = outbounds.FromExit("wg1", egress.ExitFromWireGuard(wg))
	if err != nil {
		t.Fatalf("FromExit wireguard: %v", err)
	}
	if m.Endpoint["type"] != "wireguard" {
		t.Errorf("type = %v, want wireguard endpoint", m.Endpoint["type"])
	}
	// Router is not a sing-box outbound.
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
			// Decision (spike §8 item 10): gecko is an error, never
			// silently dropped or emitted with invented sizes.
			name: "hysteria2 obfs=gecko is rejected",
			raw:  "hysteria2://pwd@hy.example.com:443?obfs=gecko&obfs-password=x#HY",
			want: "obfs=gecko is not supported",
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

func TestSocks5hDowngradeIsWarnedNotSilent(t *testing.T) {
	t.Setenv("PGW_USER", "")
	t.Setenv("PGW_PASS", "")
	t.Setenv("PGW_REMOTE_DNS", "")

	// socks5h has no sing-box outbound equivalent for remote DNS
	// (spike §2, §8 item 4): the mapping must still emit a plain
	// socks5 outbound, but must say so in a warning — never
	// silently pretend remote resolution happens.
	m, err := outbounds.FromURI("skh", "socks5h://socks.example.com:1080#SKH")
	if err != nil {
		t.Fatalf("FromURI error: %v", err)
	}
	checkJSON(t, m.Outbound, `{"type":"socks","tag":"skh","server":"socks.example.com","server_port":1080,"version":"5"}`)
	if !hasWarning(m.Warnings, "no sing-box outbound equivalent") {
		t.Errorf("warnings = %v, want a remote-DNS downgrade warning", m.Warnings)
	}
	if !hasWarning(m.Warnings, "will NOT resolve") {
		t.Errorf("warnings = %v, want the warning to state the proxy will not resolve remotely", m.Warnings)
	}
}

func TestDroppedTransportsAreRecorded(t *testing.T) {
	t.Setenv("PGW_USER", "")
	t.Setenv("PGW_PASS", "")
	t.Setenv("PGW_REMOTE_DNS", "")

	// quic / httpupgrade: the parser drops their parameters, exactly
	// as lib/mihomo-exit-config.py does (spike §2.1, §8 item 9).
	// Record the drop in a warning; do NOT invent a transport.
	for _, raw := range []string{
		"vless://" + uuid6 + "@vl.example.com:443?security=tls&type=quic#VL-Q",
		"vless://" + uuid6 + "@vl.example.com:443?security=tls&type=httpupgrade&path=/up#VL-HU",
	} {
		m, err := outbounds.FromURI("vl", raw)
		if err != nil {
			t.Fatalf("FromURI(%q) error: %v", raw, err)
		}
		if _, ok := m.Outbound["transport"]; ok {
			t.Errorf("FromURI(%q) emitted a transport object, want none (parameters were dropped)", raw)
		}
		if !hasWarning(m.Warnings, "recorded but not mapped") {
			t.Errorf("FromURI(%q) warnings = %v, want a dropped-transport warning", raw, m.Warnings)
		}
	}
}

// ---------------------------------------------------------------------------
// Bridge configuration
// ---------------------------------------------------------------------------

func TestBridgeConfig(t *testing.T) {
	t.Setenv("PGW_USER", "")
	t.Setenv("PGW_PASS", "")
	t.Setenv("PGW_REMOTE_DNS", "")

	cfgBytes, warnings, err := ConfigForURI("vm", "vmess://eyJhZGQiOiIxMC4wLjAuMSIsInBvcnQiOjgwODAsImlkIjoiMjIyMjIyMjItMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1IiwiYWlkIjowLCJuZXQiOiJ0Y3AifQ", 11080)
	if err != nil {
		t.Fatalf("ConfigForURI error: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	var cfg map[string]any
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatalf("decode bridge config: %v", err)
	}
	// The bridge log stays at warn: info logs every
	// inbound/outbound connection, which grew the bridge log
	// to gigabytes under scanner traffic.
	logCfg, ok := cfg["log"].(map[string]any)
	if !ok || logCfg["level"] != "warn" {
		t.Errorf("log = %v, want {\"level\": \"warn\"}", cfg["log"])
	}
	// No TUN inbound, no sniff rule, no route rules, no rule-set:
	// the config is exactly one SOCKS inbound + one outbound +
	// route.final (the default destination, not a rule).
	if _, ok := cfg["endpoints"]; ok {
		t.Errorf("proxy bridge config has endpoints, want none")
	}
	route, ok := cfg["route"].(map[string]any)
	if !ok {
		t.Fatalf("bridge config has no route section, want {\"final\": \"vm\"}")
	}
	if route["final"] != "vm" {
		t.Errorf("route.final = %v, want vm", route["final"])
	}
	if _, ok := route["rules"]; ok {
		t.Errorf("route has rules, want only final")
	}
	inbounds, ok := cfg["inbounds"].([]any)
	if !ok || len(inbounds) != 1 {
		t.Fatalf("inbounds = %v, want exactly one", cfg["inbounds"])
	}
	checkJSON(t, inbounds[0], `{"type":"socks","tag":"socks-in","listen":"127.0.0.1","listen_port":11080}`)
	outbounds, ok := cfg["outbounds"].([]any)
	if !ok || len(outbounds) != 1 {
		t.Fatalf("outbounds = %v, want exactly one", cfg["outbounds"])
	}
	if out, _ := outbounds[0].(map[string]any); out["type"] != "vmess" || out["tag"] != "vm" {
		t.Errorf("outbound = %v, want the single vmess outbound tagged vm", outbounds[0])
	}
}

func TestBridgeConfigWireGuard(t *testing.T) {
	wg := migrate.WireGuardExit{
		Name: "wg1", Address: "10.6.0.2/32", PrivateKey: wgPrivKey,
		Server: "wg.example.com", Port: 51820, PublicKey: wgPubKey,
		MTU: 1400, PersistentKeepalive: 15,
	}
	cfgBytes, err := ConfigForWireGuard("wg1", wg, 11081)
	if err != nil {
		t.Fatalf("ConfigForWireGuard error: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatalf("decode bridge config: %v", err)
	}
	if _, ok := cfg["outbounds"]; ok {
		t.Errorf("wireguard bridge config has outbounds, want none (WireGuard is an endpoint)")
	}
	endpoints, ok := cfg["endpoints"].([]any)
	if !ok || len(endpoints) != 1 {
		t.Fatalf("endpoints = %v, want exactly one", cfg["endpoints"])
	}
	if ep, _ := endpoints[0].(map[string]any); ep["type"] != "wireguard" || ep["tag"] != "wg1" {
		t.Errorf("endpoint = %v, want the single wireguard endpoint tagged wg1", endpoints[0])
	}
	// route.final names the endpoint tag: an endpoint is not an
	// outbound, so without a final the socks inbound would have no
	// destination. No rules are emitted — final is the default
	// destination, and every bridge config carries it (see
	// TestBridgeConfig).
	route, ok := cfg["route"].(map[string]any)
	if !ok {
		t.Fatalf("wireguard bridge config has no route section, want {\"final\": \"wg1\"}")
	}
	if route["final"] != "wg1" {
		t.Errorf("route.final = %v, want wg1", route["final"])
	}
	if _, ok := route["rules"]; ok {
		t.Errorf("route has rules, want only final")
	}
}

func TestBridgeConfigDirect(t *testing.T) {
	cfgBytes, err := Config("local", outbounds.Mapped{Outbound: outbounds.Direct("local")}, 11082)
	if err != nil {
		t.Fatalf("Config direct error: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatal(err)
	}
	outbounds, _ := cfg["outbounds"].([]any)
	if len(outbounds) != 1 {
		t.Fatalf("outbounds = %v, want one direct outbound", cfg["outbounds"])
	}
	checkJSON(t, outbounds[0], `{"type":"direct","tag":"local"}`)
}

func TestBridgeConfigErrors(t *testing.T) {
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

// ---------------------------------------------------------------------------
// sing-box check over the generated bridge configs
// ---------------------------------------------------------------------------

// findSingBox locates a sing-box 1.14.7 binary: $SINGBOX_BIN first,
// then the spike's /tmp download location, then PATH. It returns ""
// when none is found and the test is skipped (the sandbox cannot
// always download it; the server re-run is then required).
func findSingBox(t *testing.T) string {
	t.Helper()
	for _, cand := range []string{
		os.Getenv("SINGBOX_BIN"),
		"/tmp/singbox-1.14.7/sing-box-1.14.7-linux-amd64/sing-box",
	} {
		if cand != "" {
			if _, err := os.Stat(cand); err == nil {
				return cand
			}
		}
	}
	if p, err := exec.LookPath("sing-box"); err == nil {
		return p
	}
	return ""
}

func TestSingBoxCheck(t *testing.T) {
	t.Setenv("PGW_USER", "")
	t.Setenv("PGW_PASS", "")
	t.Setenv("PGW_REMOTE_DNS", "")

	bin := findSingBox(t)
	if bin == "" {
		t.Skip("no sing-box binary available (set SINGBOX_BIN to a 1.14.7 binary to run this test); re-run on the server")
	}
	versionOut, err := exec.Command(bin, "version").Output()
	if err != nil {
		t.Fatalf("sing-box version failed: %v", err)
	}
	if !strings.Contains(string(versionOut), "1.14.7") {
		t.Skipf("sing-box binary is not 1.14.7, skipping: %s", strings.TrimSpace(string(versionOut)))
	}

	// One bridge config per exit, each with its own SOCKS port.
	uris := []struct{ tag, raw string }{
		{"ss", "ss://aes-256-gcm:password123@example.com:8388#SS"},
		{"ss22", "ss://2022-blake3-aes-256-gcm:" + ss2022Key + "@ss.example.com:8388#SS22"},
		{"vm", "vmess://eyJ2IjoiMiIsInBzIjoiVk0tV1MiLCJhZGQiOiJ2bS5leGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1NSIsImFpZCI6IjIiLCJzY3kiOiJhdXRvIiwibmV0Ijoid3MiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiJjZG4uZXhhbXBsZS5jb20iLCJwYXRoIjoiL3JheSIsInRscyI6InRscyIsInNuaSI6InNuaS5leGFtcGxlLmNvbSJ9#VM-WS"},
		{"tj", "trojan://secret123@trojan.example.com:443?sni=sni.example.com&allowInsecure=1&type=ws&host=ws.example.com&path=%252Ftrojan#TJ-WS"},
		{"vl", "vless://" + uuid6 + "@vl.example.com:443?security=reality&pbk=" + realityPBK + "&sid=abcd1234&fp=chrome&sni=sni.example.com&flow=xtls-rprx-vision&type=tcp#VL"},
		{"hy", "hysteria2://pass123@hy.example.com:8443?sni=sni.example.com&insecure=1&obfs=salamander&obfs-password=obfspass&mport=20000-30000#HY2"},
		{"tu", "tuic://" + uuidC + "%3Apass123@tuic.example.com:8443?sni=sni.example.com&allow_insecure=1&udp_relay_mode=quic&congestion_control=bbr#TUIC"},
		{"at", "anytls://secret@any.example.com:8443?sni=sni.example.com&insecure=1#AT"},
		{"sk", "socks5://user:pass@socks.example.com:1080#SK"},
		{"skh", "socks5h://socks.example.com:1080#SKH"},
		{"ht", "http://user:pass@http.example.com:8080#HTTP"},
		{"hts", "https://user:pass@http.example.com:8443#HTTPS"},
	}
	dir := t.TempDir()
	port := 11100
	for _, u := range uris {
		port++
		cfgBytes, _, err := ConfigForURI(u.tag, u.raw, port)
		if err != nil {
			t.Fatalf("ConfigForURI(%s) error: %v", u.tag, err)
		}
		path := filepath.Join(dir, u.tag+".json")
		if err := os.WriteFile(path, cfgBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "check", "-c", path)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("sing-box check -c %s (%s) failed: %v\n%s", path, u.tag, err, out)
		}
	}

	// WireGuard bridge config (endpoint + route.final).
	port++
	wg := migrate.WireGuardExit{
		Name: "wg1", Address: "10.6.0.2/32", IPv6: "fd00::2/128",
		PrivateKey: wgPrivKey, Server: "wg.example.com", Port: 51820,
		PublicKey: wgPubKey, PresharedKey: wgPSK,
		AllowedIPs: []string{"0.0.0.0/0", "::/0"}, MTU: 1400, PersistentKeepalive: 15,
	}
	wgCfg, err := ConfigForWireGuard("wg1", wg, port)
	if err != nil {
		t.Fatalf("ConfigForWireGuard error: %v", err)
	}
	wgPath := filepath.Join(dir, "wg1.json")
	if err := os.WriteFile(wgPath, wgCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "check", "-c", wgPath).CombinedOutput(); err != nil {
		t.Errorf("sing-box check -c %s (wireguard) failed: %v\n%s", wgPath, err, out)
	}

	// Direct and block bridge configs.
	directCfg, err := Config("direct", outbounds.Mapped{Outbound: outbounds.Direct("direct")}, port+1)
	if err != nil {
		t.Fatal(err)
	}
	blockCfg, err := Config("block", outbounds.Mapped{Outbound: outbounds.Block("block")}, port+2)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		tag string
		cfg []byte
	}{
		{"direct", directCfg},
		{"block", blockCfg},
	} {
		path := filepath.Join(dir, tc.tag+".json")
		if err := os.WriteFile(path, tc.cfg, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(bin, "check", "-c", path).CombinedOutput(); err != nil {
			t.Errorf("sing-box check -c %s (%s) failed: %v\n%s", path, tc.tag, err, out)
		}
	}
}
