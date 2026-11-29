// Package bridge renders one minimal sing-box bridge configuration
// per exit, from the mapped objects in internal/dataplane/outbounds.
//
// One exit = one sing-box process = one configuration:
//
//	{
//	  "log": {"level": "info"},
//	  "inbounds": [
//	    {"type": "socks", "tag": "socks-in",
//	     "listen": "127.0.0.1", "listen_port": <socksPort>}
//	  ],
//	  "outbounds": [<the exit's outbound>],
//	  "route": {"final": "<exit tag>"}
//	}
//
// The Go side dials 127.0.0.1:<socksPort> with a SOCKS5 CONNECT for
// the target domain (TCP) or a UDP ASSOCIATE (UDP); sing-box only
// speaks the exit protocol. There is deliberately no TUN inbound,
// no sniff rule, no route.rules and no rule-set in this config —
// takeover, sniffing and routing all live in Go (M13 route (ii);
// see NEXT_ALIGNMENT.md §1.6).
//
// "route.final" is the default destination for the socks inbound,
// not a routing rule: no rules are ever emitted. It is present on
// every bridge config, not only WireGuard ones, so the inbound's
// destination is explicit and does not depend on sing-box's
// "first outbound" default. For a WireGuard exit it is also the
// only way to name a destination at all: a WireGuard exit has no
// outbound, only an endpoint, so without a final the socks inbound
// would have nowhere to send traffic. (Whether sing-box accepts
// an endpoint tag as route.final at runtime still needs a live run
// on the server; `sing-box check` accepts it — see TestSingBoxCheck.)
//
// Port allocation is the caller's job (the process-management
// module owns the per-exit port); this package only validates the
// port it is given.
package bridge

import (
	"encoding/json"
	"fmt"

	"github.com/Xiuyixx/5GPN-X/internal/dataplane/outbounds"
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/migrate"
)

// SocksInboundTag is the tag of the SOCKS inbound in every bridge config.
const SocksInboundTag = "socks-in"

// BridgeListen is the only address a bridge SOCKS inbound listens
// on: loopback. The bridge is never exposed beyond the host.
const BridgeListen = "127.0.0.1"

// Config renders the minimal bridge configuration for one exit.
// tag is the sing-box tag for the exit's outbound/endpoint (normally
// the exit name); socksPort is the loopback port the SOCKS inbound
// listens on, allocated by the caller.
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
	cfg := map[string]any{
		"log": map[string]any{"level": "info"},
		"inbounds": []any{
			map[string]any{
				"type":        "socks",
				"tag":         SocksInboundTag,
				"listen":      BridgeListen,
				"listen_port": socksPort,
			},
		},
		// Default destination for the socks inbound (see file header).
		"route": map[string]any{"final": tag},
	}
	switch {
	case m.Outbound != nil:
		cfg["outbounds"] = []any{m.Outbound}
	case m.Endpoint != nil:
		cfg["endpoints"] = []any{m.Endpoint}
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// ConfigForURI parses raw (a proxy share URI) and renders the bridge
// configuration for it. Warnings from the mapping (socks5h remote
// DNS, dropped quic/httpupgrade transport) are returned alongside
// the config; the caller should surface them.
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
// WireGuard exit (endpoint form; see file header).
func ConfigForWireGuard(tag string, wg migrate.WireGuardExit, socksPort int) ([]byte, error) {
	m, err := outbounds.FromWireGuard(tag, wg)
	if err != nil {
		return nil, err
	}
	return Config(tag, m, socksPort)
}

// ConfigForDirect renders the bridge configuration for a direct exit
// (SOCKS inbound + direct outbound).
func ConfigForDirect(tag string, socksPort int) ([]byte, error) {
	if err := validateBridgeArgs(tag, socksPort); err != nil {
		return nil, err
	}
	return Config(tag, outbounds.Mapped{Outbound: outbounds.Direct(tag)}, socksPort)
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
