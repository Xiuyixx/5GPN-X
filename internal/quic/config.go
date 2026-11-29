package quic

import (
	"fmt"
	"net"
	"time"
)

// Defaults for the QUIC takeover server. The 512-session cap comes
// from the 5gpn-next production OOM post-mortem quoted in
// NEXT_ALIGNMENT.md §1.5: 4096 sessions' kernel-buffer upper bound
// (~1664MB) blew a 512MB cgroup. 512 keeps the bound small on the
// same class of box while still covering a household of clients;
// raise MaxSessions only with the memory budget to match.
const (
	DefaultMaxSessions = 512
	DefaultIdleTimeout = 90 * time.Second
	// DefaultMaxInitialPackets follows 5gpn-next: up to 8 Initial
	// datagrams may arrive before the ClientHello is complete
	// (post-quantum key shares fragment it); past that the hint
	// table is consulted instead of buffering more.
	DefaultMaxInitialPackets = 8
	DefaultPendingTimeout    = 10 * time.Second
	DefaultClientCIDR        = "172.22.0.0/16"
)

type Config struct {
	Listen  string
	DNSFile string
	// MaxSessions caps concurrent relay sessions (0 = DefaultMaxSessions).
	MaxSessions int
	// IdleTimeout drops a session after this long without traffic in
	// either direction (0 = DefaultIdleTimeout).
	IdleTimeout time.Duration
	// MaxInitialPackets is how many Initial datagrams without an SNI
	// are buffered before the hint table is consulted (0 = default).
	MaxInitialPackets int
	// PendingTimeout drops a half-open handshake that never produced
	// an SNI or a hint hit (0 = DefaultPendingTimeout).
	PendingTimeout time.Duration
	// ClientCIDRs restricts which source networks may use the
	// takeover port (nil = DefaultClientCIDR). This is the second
	// layer behind the firewall; it must never be empty in production.
	// Production wiring (install.Runtime) passes "0.0.0.0/0" and
	// "::/0": the phone's QUIC datagrams arrive from a public IP,
	// so the 172.22 default would drop them all before any SNI
	// handling; admission is enforced by the policy decision and
	// the self-connection guard instead.
	ClientCIDRs []string
	// GatewayIP is the gateway's own IP, used by the self-connect
	// guard ("" = only literal loopback targets are rejected).
	GatewayIP string
}

// WithDefaults fills zero-valued tunables with the defaults above.
func (c Config) WithDefaults() Config {
	if c.MaxSessions <= 0 {
		c.MaxSessions = DefaultMaxSessions
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = DefaultIdleTimeout
	}
	if c.MaxInitialPackets <= 0 {
		c.MaxInitialPackets = DefaultMaxInitialPackets
	}
	if c.PendingTimeout <= 0 {
		c.PendingTimeout = DefaultPendingTimeout
	}
	if len(c.ClientCIDRs) == 0 {
		c.ClientCIDRs = []string{DefaultClientCIDR}
	}
	return c
}

// ValidateServer checks the fields the takeover server itself needs.
// It does not require DNSFile: the server dials by domain through
// the egress layer and never does its own backend DNS lookup.
func (c Config) ValidateServer() error {
	if c.Listen == "" {
		return fmt.Errorf("QUIC listen address is required")
	}
	if c.MaxSessions <= 0 {
		return fmt.Errorf("QUIC max sessions must be positive")
	}
	if c.IdleTimeout <= 0 {
		return fmt.Errorf("QUIC idle timeout must be positive")
	}
	if c.MaxInitialPackets <= 0 {
		return fmt.Errorf("QUIC max initial packets must be positive")
	}
	if c.PendingTimeout <= 0 {
		return fmt.Errorf("QUIC pending timeout must be positive")
	}
	if len(c.ClientCIDRs) == 0 {
		return fmt.Errorf("QUIC client CIDRs must not be empty")
	}
	for _, cidr := range c.ClientCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("invalid QUIC client CIDR %q: %w", cidr, err)
		}
	}
	if c.GatewayIP != "" && net.ParseIP(c.GatewayIP) == nil {
		return fmt.Errorf("invalid QUIC gateway IP %q", c.GatewayIP)
	}
	return nil
}

// parseClientCIDRs parses the configured CIDRs (already validated).
func (c Config) parseClientCIDRs() []*net.IPNet {
	out := make([]*net.IPNet, 0, len(c.ClientCIDRs))
	for _, cidr := range c.ClientCIDRs {
		if _, n, err := net.ParseCIDR(cidr); err == nil {
			out = append(out, n)
		}
	}
	return out
}
