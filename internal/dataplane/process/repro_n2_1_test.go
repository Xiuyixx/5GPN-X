package process

import (
	"encoding/json"
	"testing"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/node"
)

// TestBridgeConfigFromURIAndFromExitAgree is the N2-1
// reproduction: the same exit rendered via the add-exit path
// (FromURI / fresh node.Parse) and via the set-exit / gateway path
// (FromExit over a Parsed that went through the exit store's JSON
// round-trip) must produce identical bridge configs, or tryAdopt's
// comparison kills a live bridge and restarts it on a new port on
// every cross-process Add.
//
// Outcome (2026-11-28): the two paths DO agree on every URI
// scheme — the report's suspected mapped-input difference does
// not exist in code. The acceptance failure is therefore not a
// rendering difference; tryAdopt now compares semantically
// (bridgeConfigsEquivalent) so no formatting or renderer drift
// can ever reject an equivalent bridge again, and a mismatch
// records exactly which fields differ instead of silently
// restarting. This test guards the equivalence itself.
func TestBridgeConfigFromURIAndFromExitAgree(t *testing.T) {
	uris := []string{
		"socks5://127.0.0.1:11080",
		"socks5://user:pass@127.0.0.1:11080",
		"ss://YWVzLTEyOC1nY206cGFzc3dvcmQ@127.0.0.1:8388",
		"trojan://password@127.0.0.1:443",
		"vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443?security=tls&sni=example.com#n",
		"vmess://eyJ2IjoiMiIsInBzIjoiYSIsImFkZCI6IjEyNy4wLjAuMSIsInBvcnQiOiIxMDA4NiIsImlkIjoiMTExMTExMTEtMTExMS0xMTExLTExMTEtMTExMTExMTExMTExIiwiYWlkIjowLCJuZXQiOiJ0Y3AiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiIiLCJwYXRoIjoiIiwidGxzIjoiIn0=",
		"hysteria2://password@127.0.0.1:443",
		"tuic://11111111-1111-1111-1111-111111111111:password@127.0.0.1:443",
		"anytls://password@127.0.0.1:443",
		"http://user:pass@127.0.0.1:8080",
	}
	for _, uri := range uris {
		// Path A: add-exit — fresh parse straight from the URI.
		mA, err := outbounds.FromURI("testn2", uri)
		if err != nil {
			t.Fatalf("FromURI %q: %v", uri, err)
		}
		cfgA, err := BridgeConfig([]outbounds.Mapped{mA}, mA.Tag(), 7891)
		if err != nil {
			t.Fatalf("BridgeConfig A %q: %v", uri, err)
		}
		// Path B: set-exit / gateway — Parsed through the exit
		// store's JSON round-trip (<name>.yaml holds Parsed JSON),
		// then FromExit.
		p, err := node.Parse(uri)
		if err != nil {
			t.Fatalf("node.Parse %q: %v", uri, err)
		}
		raw, err := json.MarshalIndent(p, "", "  ")
		if err != nil {
			t.Fatalf("marshal %q: %v", uri, err)
		}
		var stored node.Parsed
		if err := json.Unmarshal(raw, &stored); err != nil {
			t.Fatalf("unmarshal %q: %v", uri, err)
		}
		exit := egress.ExitFromParsed("testn2", &stored)
		mB, err := outbounds.FromExit("testn2", exit)
		if err != nil {
			t.Fatalf("FromExit %q: %v", uri, err)
		}
		cfgB, err := BridgeConfig([]outbounds.Mapped{mB}, mB.Tag(), 7891)
		if err != nil {
			t.Fatalf("BridgeConfig B %q: %v", uri, err)
		}
		if string(cfgA) != string(cfgB) {
			t.Errorf("URI %q:\n--- FromURI (add-exit) ---\n%s\n--- FromExit (set-exit, stored Parsed) ---\n%s",
				uri, cfgA, cfgB)
		}
	}
}
