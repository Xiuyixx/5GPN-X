// Package bridge renders one loopback-only Mihomo SOCKS bridge per exit.
// JSON is a YAML subset and also supports the manager's JSON validation.
package bridge

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
)

// SocksInboundTag remains for callers; socks-port has no inbound tag.
const SocksInboundTag = "socks-in"

// BridgeListen is the only address a bridge SOCKS inbound listens
// on: loopback. The bridge is never exposed beyond the host.
const BridgeListen = "127.0.0.1"

// Config renders one TCP/UDP SOCKS listener, no control API or TUN.
func Config(tag string, m outbounds.Mapped, socksPort int) ([]byte, error) {
	if err := validateBridgeArgs(tag, socksPort); err != nil {
		return nil, err
	}
	if m.Outbound == nil && m.Endpoint == nil {
		return nil, fmt.Errorf("bridge config for %q: nothing mapped", tag)
	}
	if m.Outbound != nil && m.Endpoint != nil {
		return nil, fmt.Errorf("bridge config for %q: both outbound and endpoint mapped", tag)
	}
	if m.Tag() != tag {
		return nil, fmt.Errorf("bridge tag %q does not match proxy name %q", tag, m.Tag())
	}
	proxy := map[string]any(m.Outbound)
	if proxy == nil {
		proxy = m.Endpoint
	}
	// Rule targets use a comma-delimited grammar with reserved built-ins.
	// Encode untrusted exit names, preserving identity for config adoption.
	proxy = maps.Clone(proxy)
	name := "exit-" + base64.RawURLEncoding.EncodeToString([]byte(tag))
	proxy["name"] = name
	cfg := map[string]any{
		"socks-port": socksPort, "mixed-port": 0, "allow-lan": false, "bind-address": BridgeListen,
		"mode": "rule", "log-level": "warning", "ipv6": true,
		"profile": map[string]bool{"store-selected": false, "store-fake-ip": false},
		"dns":     map[string]any{"enable": false, "fallback-filter": map[string]bool{"geoip": false}},
		"proxies": []any{proxy},
		// Mihomo skips a match on a TCP-only proxy for UDP, then defaults
		// to DIRECT if no rule remains. Never let that bypass the exit.
		"rules": []string{
			// Match literal destinations only. Do not resolve proxy domains locally.
			"IP-CIDR,0.0.0.0/8,REJECT,no-resolve",
			"IP-CIDR,10.0.0.0/8,REJECT,no-resolve",
			"IP-CIDR,100.64.0.0/10,REJECT,no-resolve",
			"IP-CIDR,127.0.0.0/8,REJECT,no-resolve",
			"IP-CIDR,169.254.0.0/16,REJECT,no-resolve",
			"IP-CIDR,172.16.0.0/12,REJECT,no-resolve",
			"IP-CIDR,192.168.0.0/16,REJECT,no-resolve",
			"IP-CIDR,224.0.0.0/4,REJECT,no-resolve",
			"IP-CIDR,240.0.0.0/4,REJECT,no-resolve",
			"IP-CIDR6,::1/128,REJECT,no-resolve",
			"IP-CIDR6,fc00::/7,REJECT,no-resolve",
			"IP-CIDR6,fe80::/10,REJECT,no-resolve",
			"MATCH," + name, "MATCH,REJECT",
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// ConfigForURI also returns any warnings about URI semantics.
func ConfigForURI(tag, raw string, socksPort int) ([]byte, []string, error) {
	m, err := outbounds.FromURI(tag, raw)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := Config(tag, m, socksPort)
	if err != nil {
		return nil, nil, err
	}
	return cfg, m.Warnings, nil
}

// ConfigForExit renders the bridge configuration for one
// management-plane exit.
func ConfigForExit(tag string, e *egress.Exit, socksPort int) ([]byte, []string, error) {
	m, err := outbounds.FromExit(tag, e)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := Config(tag, m, socksPort)
	if err != nil {
		return nil, nil, err
	}
	return cfg, m.Warnings, nil
}

// ConfigForWireGuard renders the bridge configuration for one
// WireGuard exit.
func ConfigForWireGuard(tag string, wg migrate.WireGuardExit, socksPort int) ([]byte, error) {
	m, err := outbounds.FromWireGuard(tag, wg)
	if err != nil {
		return nil, err
	}
	return Config(tag, m, socksPort)
}

func validateBridgeArgs(tag string, socksPort int) error {
	if tag == "" {
		return fmt.Errorf("bridge outbound tag is required")
	}
	if socksPort < 1 || socksPort > 65535 {
		return fmt.Errorf("bridge SOCKS port %d out of range (1-65535)", socksPort)
	}
	return nil
}
