package egress

import (
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/migrate"
	"github.com/Xiuyixx/5GPN-X/internal/node"
)

func mustParse(t *testing.T, uri string) *node.Parsed {
	t.Helper()
	p, err := node.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRegistryParsedMetadata(t *testing.T) {
	r := NewRegistry()
	p := mustParse(t, "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@10.0.0.1:8388#Tokyo")
	// The exit name is the caller's name, not the URI fragment:
	// Parsed.Name is "Tokyo" but the exit is registered as "jp1".
	if err := r.RegisterParsed("jp1", p); err != nil {
		t.Fatal(err)
	}
	if err := r.RegisterParsed("jp1", p); err == nil {
		t.Fatal("duplicate metadata registration accepted")
	}
	got, ok := r.GetParsed("jp1")
	if !ok || got.Server != "10.0.0.1" || got.Port != 8388 {
		t.Fatalf("GetParsed: %#v, %v", got, ok)
	}
	e, ok := r.GetExit("jp1")
	if !ok {
		t.Fatal("GetExit missing")
	}
	if e.Type != "shadowsocks" {
		t.Fatalf("exit type = %q, want shadowsocks (exits.sh .type vocabulary, not mihomo \"ss\")", e.Type)
	}
	if e.Addr() != "10.0.0.1:8388" {
		t.Fatalf("Addr = %q", e.Addr())
	}
	if e.InterfaceName() != "pgw-jp1" {
		t.Fatalf("InterfaceName = %q", e.InterfaceName())
	}

	// Replace swaps the metadata in place.
	p2 := mustParse(t, "trojan://secret@10.0.0.2:443#Tokyo2")
	if err := r.ReplaceParsed("jp1", p2); err != nil {
		t.Fatal(err)
	}
	e, _ = r.GetExit("jp1")
	if e.Type != "trojan" || e.Server != "10.0.0.2" {
		t.Fatalf("after replace: %#v", e)
	}

	// WireGuard metadata lives alongside URI metadata.
	wg, err := migrate.ParseWireGuardText("[Interface]\nPrivateKey = k\nAddress = 10.6.0.2/32\n\n[Peer]\nPublicKey = p\nEndpoint = 203.0.113.1:51820\nAllowedIPs = 0.0.0.0/0\n", "/etc/wireguard/pgw-wg1.conf", "wg1")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.RegisterWireGuard(wg); err != nil {
		t.Fatal(err)
	}
	gotWG, ok := r.GetWireGuard("wg1")
	if !ok || gotWG.Endpoint != "203.0.113.1:51820" {
		t.Fatalf("GetWireGuard: %#v, %v", gotWG, ok)
	}
	if names := len(r.ListExits()); names != 2 {
		t.Fatalf("ListExits len = %d, want 2", names)
	}

	r.RemoveParsed("jp1")
	if _, ok := r.GetParsed("jp1"); ok {
		t.Fatal("RemoveParsed did not drop metadata")
	}
	r.RemoveExit("wg1")
	if _, ok := r.GetExit("wg1"); ok {
		t.Fatal("RemoveExit did not drop metadata")
	}
}

func TestRegistrySyncMetadata(t *testing.T) {
	r := NewRegistry()
	p := mustParse(t, "socks5://10.0.0.3:1080#S1")
	if err := r.RegisterParsed("s1", p); err != nil {
		t.Fatal(err)
	}
	// A snapshot replace drops entries not in the snapshot.
	if err := r.SyncMetadata([]*Exit{ExitFromParsed("s2", mustParse(t, "socks5://10.0.0.4:1080#S2"))}); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.GetExit("s1"); ok {
		t.Fatal("stale metadata survived SyncMetadata")
	}
	if _, ok := r.GetExit("s2"); !ok {
		t.Fatal("snapshot metadata missing after SyncMetadata")
	}
	if err := r.SyncMetadata([]*Exit{{Name: "local"}}); err == nil {
		t.Fatal("reserved name accepted by SyncMetadata")
	}
}

func TestTypeForParsed(t *testing.T) {
	cases := map[string]string{
		"ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@10.0.0.1:8388": "shadowsocks",
		"socks5://10.0.0.1:1080":                         "socks",
		"socks://10.0.0.1:1080":                          "socks",
		"http://user:pass@10.0.0.1:8080":                 "http",
		"vmess://eyJhZGQiOiIxMC4wLjAuMSIsInBvcnQiOjQ0MywiaWQiOiIxMTExMTExMS0xMTExLTExMTEtMTExMS0xMTExMTExMTExMTEiLCJuZXQiOiJ0Y3AiLCJ0bHMiOiIiLCJwcyI6IlYifQ==": "vmess",
	}
	for uri, want := range cases {
		p := mustParse(t, uri)
		if got := TypeForParsed(p); got != want {
			t.Errorf("TypeForParsed(%s) = %q, want %q", uri, got, want)
		}
	}
}
