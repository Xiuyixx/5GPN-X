// Self-connection guard, layer 2/3 of the three-layer model
// (5gpn-next internal/egress/selfguard.go, converged here so there
// is exactly one implementation; layer 1 is the registration in
// guard.go: SetGatewayIP / SetGatewayHost).
//
// Background: DoT rewrites a proxied domain to the gateway IP, so
// client traffic lands on the takeover ports. If an egress dial
// then resolves back to that same IP, the gateway dials its own
// takeover port, the takeover dials out again, and so on — an
// unbounded loop that fills TIME_WAIT and OOMs the box (production
// incident: 25k self-dials, cgroup 51MB -> 511MB).
//
// The three layers:
//  1. Registration (guard.go): the gateway registers its own IP(s)
//     and hostname at startup.
//  2. Pre-dial (IsSelfTakeover / guardPublicLiteral): before a
//     dial is handed over, refuse a target that IS the gateway on
//     a takeover port, or (under a PublicOnly context) a
//     non-public literal / reserved hostname.
//  3. Post-resolve (guardResolved, the Direct dialer's
//     ControlContext): after DNS resolution, check the address the
//     dialer actually selected — this catches a domain/CNAME that
//     resolves back to the gateway or to a loopback/private
//     address (DNS rebinding).
package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
)

// ErrSelfConnect means the target is the gateway's own takeover
// port: dialing it would loop back into the gateway.
var ErrSelfConnect = errors.New("target is the gateway's own takeover port, self-connection blocked")

// ErrNonPublicTarget means a takeover dial targets a loopback,
// private or link-local address. The takeover ingress dials on
// behalf of clients; letting it reach such targets would let any
// client on the client range reach services that only listen on
// loopback (e.g. a bridge control interface) or cloud metadata.
var ErrNonPublicTarget = errors.New("target is a loopback/private address, takeover ingress does not dial it (self-connection guard)")

// takeoverPorts are the ports the gateway itself listens on for
// takeover traffic. Only these ports can loop: the gateway never
// initiates an egress dial from any other port.
var takeoverPorts = map[int]bool{80: true, 443: true, 853: true}

// nonPublicPrefixes are address ranges that are never valid public
// egress targets, on top of what netip.Addr already reports
// (loopback / private / unspecified / link-local / multicast).
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
}

// IsPublicAddr reports whether ip is a publicly routable unicast
// address.
func IsPublicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// isNonPublicHostname blocks hostnames that unambiguously point at
// this machine, the LAN, or a cloud metadata service, so a client
// cannot borrow a remote SOCKS5 exit's resolver to reach them.
func isNonPublicHostname(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return true
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") ||
		h == "instance-data" {
		return true
	}
	return false
}

func normalizeHost(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	return strings.TrimSuffix(host, ".")
}

// guardPublicLiteral blocks non-public IP literals and reserved
// hostnames before a dial is handed over, but only under a
// PublicOnly context (the gateway's own probes and tests dialing
// loopback backends carry no such mark and are unaffected). Domain
// targets dialed DIRECT are checked again after resolution by
// guardResolved; domain targets dialed via SOCKS5 are resolved by
// the far end, so the literal/hostname check here is the layer
// that applies to them.
func guardPublicLiteral(ctx context.Context, addr string) error {
	if !IsPublicOnly(ctx) {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !IsPublicAddr(ip) {
			return ErrNonPublicTarget
		}
		return nil
	}
	if isNonPublicHostname(host) {
		return ErrNonPublicTarget
	}
	return nil
}

// IsSelfTakeover reports whether addr unambiguously names the
// gateway's own takeover port: a registered gateway IP (or the
// gateway hostname) on port 80, 443 or 853.
//
// Only takeover ports are blocked: the gateway may legitimately
// reach its own other services (e.g. the panel), and dialing those
// cannot loop because they never re-enter the takeover path.
func IsSelfTakeover(addr string) bool {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		port, err = net.LookupPort("tcp", portStr)
		if err != nil {
			return false
		}
	}
	if !takeoverPorts[port] {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return IsGatewayIP(ip)
	}
	return IsGatewayHost(host)
}

// guardResolved is the Direct dialer's ControlContext: it runs
// after DNS resolution, before connect, on the address the dialer
// actually selected. It catches the cases the pre-dial check
// cannot see — a domain (or CNAME chain) resolving back to the
// gateway IP, or to a loopback/private address. Like every guard
// layer it only applies under a PublicOnly context.
func guardResolved(ctx context.Context, _ string, address string, _ syscall.RawConn) error {
	// F7-22: the self-takeover check is unconditional here too
	// — a domain resolving back to the gateway IP loops no
	// matter which context dialed it. guardPublicLiteral keeps
	// its own PublicOnly gate.
	if IsSelfTakeover(address) {
		return ErrSelfConnect
	}
	return guardPublicLiteral(ctx, address)
}

// isIPv6Literal reports whether the host part of addr is an IPv6
// literal.
func isIPv6Literal(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && ip.Unmap().Is6()
}
