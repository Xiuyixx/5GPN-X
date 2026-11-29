// Package egress: self-connection guard (gateway loop protection).
//
// Background (5gpn-next §2.4, production incident): DoT rewrites a
// proxied domain to the gateway IP; if an egress dial then resolves
// back to that same IP it dials the gateway's own takeover ports and
// loops forever, filling TIME_WAIT and OOMing the process. Three
// layers stop it:
//
//  1. Registration: the gateway registers its own IP(s) and hostname
//     here (SetGatewayIP / SetGatewayHost), called by the ingress
//     Gateway at startup.
//  2. Direct dials: when the dial context carries PublicOnly, the
//     target is resolved first and any address that is a gateway IP
//     or loopback is refused before dialing (net.Dialer.Control
//     cannot see the resolved IP, so the check happens here).
//  3. SOCKS5 dials: the far end resolves the target, so the check
//     must happen before the CONNECT is handed over: a gateway
//     hostname or a gateway/loopback IP literal is refused here.
//
// The guard only applies under a PublicOnly context, so existing
// callers (health probes, tests dialing 127.0.0.1 backends) are
// unaffected.
package egress

import (
	"context"
	"net"
	"strings"
	"sync"
)

type publicOnlyKey struct{}

// PublicOnly marks ctx as an egress dial that must never loop back to
// the gateway itself. Ingress wraps every outbound dial with it.
func PublicOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, publicOnlyKey{}, true)
}

// IsPublicOnly reports whether ctx carries the PublicOnly mark.
func IsPublicOnly(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(publicOnlyKey{}).(bool)
	return v
}

var (
	gwMu    sync.RWMutex
	gwIPs   = map[string]bool{}
	gwHosts = map[string]bool{}
)

// SetGatewayIP registers ip as one of the gateway's own addresses.
// It is additive: a gateway may own several IPs.
func SetGatewayIP(ip net.IP) {
	if ip == nil {
		return
	}
	gwMu.Lock()
	defer gwMu.Unlock()
	gwIPs[ip.String()] = true
}

// SetGatewayHost registers host as the gateway's own hostname
// (the DoT domain), matched case-insensitively without trailing dot.
func SetGatewayHost(host string) {
	if host = normalizeGatewayHost(host); host != "" {
		gwMu.Lock()
		defer gwMu.Unlock()
		gwHosts[host] = true
	}
}

// ResetGatewayRegistry clears all registered gateway IPs and hosts.
// It exists for tests and for gateway restarts that re-register.
func ResetGatewayRegistry() {
	gwMu.Lock()
	defer gwMu.Unlock()
	gwIPs = map[string]bool{}
	gwHosts = map[string]bool{}
}

// IsGatewayIP reports whether ip is a registered gateway address.
func IsGatewayIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	gwMu.RLock()
	defer gwMu.RUnlock()
	return gwIPs[ip.String()]
}

// IsGatewayHost reports whether host is a registered gateway hostname.
func IsGatewayHost(host string) bool {
	if host = normalizeGatewayHost(host); host == "" {
		return false
	}
	gwMu.RLock()
	defer gwMu.RUnlock()
	return gwHosts[host]
}

func normalizeGatewayHost(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	return strings.TrimSuffix(host, ".")
}

// NOTE (D23): the old pre-resolution check (checkPublicTarget,
// a LookupIPAddr before dialling) was removed with the Direct UDP
// pre-resolve loop: it cost a second DNS query per session and the
// post-resolution half (guardResolved, the dialer's
// ControlContext in selfguard.go) refuses gateway/loopback
// resolutions with no extra lookup. IP literals and gateway
// hostnames are still refused pre-dial by guardPublicLiteral.
