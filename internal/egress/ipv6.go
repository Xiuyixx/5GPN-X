// IPv6 egress capability (5gpn-next prefer_ipv4, D10).
//
// 5gpn-next probes the local host once for a usable IPv6 route and
// then fails IPv6-literal targets in 0ms when there is none, so a
// client doing Happy Eyeballs falls back to IPv4 at once instead of
// waiting out a dial timeout per IPv6 edge. 5GPN-X had the policy
// half of this (Engine.SetEgressHasV6 / ErrNoIPv6) but production
// never called it, and the dialers had no guard at all, so an IPv6
// literal could sit in the DIRECT dialer until the timeout.
//
// Both halves are wired here: ProbeLocalIPv6 (cached per process,
// same UDP-dial probe next uses) feeds the policy engine
// (manage.Manager.buildEngineLocked, install.deciderFor) and the
// DIRECT dialers (TCP in dial.go, UDP in udp.go) guard IPv6
// literals against it. The SOCKS5 dialers guard the same way
// (D40): their hasV6 comes from ProbeSocks5IPv6 at bridge
// registration when prefer_ipv4 is off, and stays false under the
// default prefer_ipv4=true — the far-end node's IPv6 capability
// is not the local host's, so the local probe never feeds them.
package egress

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// ErrNoIPv6 reports that the egress has no IPv6 capability, so an
// IPv6-literal target fails fast instead of timing out.
var ErrNoIPv6 = errors.New("egress has no IPv6 capability (prefer_ipv4)")

// probeLocalIPv6Once caches the one UDP-dial probe per process: the
// probe opens no real traffic (the kernel only performs route
// selection) and the answer cannot change without a network change.
var probeLocalIPv6Once = sync.OnceValue(func() bool {
	c, err := net.DialTimeout("udp6", "[2001:4860:4860::8888]:53", 2*time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
})

// ProbeLocalIPv6 reports whether this host has a usable IPv6 egress
// route (cached after the first probe).
func ProbeLocalIPv6() bool { return probeLocalIPv6Once() }

// guardIPv6 fails an IPv6-literal target in 0ms when the egress has
// no IPv6 capability. Domain targets pass through: they are left to
// DNS resolution (and, for DIRECT TCP, to guardResolved after it).
func guardIPv6(addr string, hasV6 bool) error {
	if hasV6 {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return nil // not a literal: DNS decides
	}
	// Only public literals fail fast: loopback / link-local /
	// private IPv6 addresses are local test/probe targets, never
	// egress traffic, and must not be refused here.
	if ip.Unmap().Is6() && IsPublicAddr(ip) {
		return fmt.Errorf("%w: %s", ErrNoIPv6, host)
	}
	return nil
}
