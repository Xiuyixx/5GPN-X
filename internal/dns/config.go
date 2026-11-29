// Package dns contains Go DNS/DoT service configuration and lifecycle primitives.
package dns

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
)

// Paths and defaults carried over verbatim from lib/dns.sh,
// lib/update-rules.sh and lib/mosdns.yaml.template. Do not change them:
// the mosdns template placeholders, on-disk state files and default
// upstreams are part of the external interface (see REWRITE_INVENTORY §4).
const (
	// DefaultMosdnsDir is where mosdns state and the rendered config live.
	DefaultMosdnsDir = "/etc/mosdns"
	// DefaultConfDir is the Go runtime config dir (/opt/5gpn/etc).
	DefaultConfDir = "/opt/5gpn/etc"
	// DefaultCertDir holds the DoT certificate served on :853.
	DefaultCertDir = "/etc/mosdns/certs"
	// DefaultDoTListen is the mosdns tcp_server listen address.
	DefaultDoTListen = "0.0.0.0:853"

	// DefaultCacheSize mirrors update-rules.sh render_config
	// (`.cache_size` missing or invalid -> 500000).
	DefaultCacheSize = 500000
	// DefaultPrivateCIDR is the transparent-proxy client range; those
	// clients walk the template's private_client sequence.
	DefaultPrivateCIDR = "172.22.0.0/16"
	// DefaultGatewayIP is the synthetic gateway IP DoT answers
	// proxied domains with (P3, 5gpn-next value): the in-network
	// gateway address, so a QUIC reply's source and the dial
	// target are the same address and RFC 9000 §9 checks pass
	// without pktinfo tricks. The old default was the server's
	// public IP; a deployed config that still carries it is
	// migrated by P7, this only changes fresh defaults.
	DefaultGatewayIP = "172.22.0.1"
	// DefaultECSIP is the subnet attached to domestic (local) queries.
	DefaultECSIP = "139.226.48.1"
	// DefaultSynthesizeTTL is the TTL of a synthesised (gateway) A
	// record: 60s, matching 5gpn-next's dot.go (was 300, the mosdns
	// template value — a stale gateway IP lingered five minutes
	// after an exit switch).
	DefaultSynthesizeTTL = 60

	// DefaultDOTCacheSize bounds the DoT upstream cache (P4):
	// 4096 entries, pruned to 3072 when full.
	DefaultDOTCacheSize = 4096
	// DefaultDOTCachePruneTo is the prune target when the cache is full.
	DefaultDOTCachePruneTo = 3072

	// DefaultPublicRatePerMin / DefaultPublicRateBurst bound the
	// per-source-IP token bucket for public (non-172.22) DoT
	// queries (B1): 60 queries/minute sustained, bursting to 30.
	// A phone browsing normally stays far under this; a scanner
	// hammering the resolver is refused with REFUSED instead.
	DefaultPublicRatePerMin = 60
	DefaultPublicRateBurst  = 30
)

// DefaultRemoteUpstreams mirrors DEFAULT_REMOTE_DNS in install.sh /
// update-rules.sh.
var DefaultRemoteUpstreams = []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}

// DefaultRemoteSecondaryFallback is the fallback list update-rules.sh
// passes to yaml_upstreams for the remote secondary leg only
// ("9.9.9.9 1.0.0.1" — deliberately not the full default remote list).
// Rendering only (render.go): the DoT pipeline races a single merged
// list and does not use a secondary leg. 9.9.9.9 (Quad9) and 1.0.0.1
// (Cloudflare) are both real public resolvers and stay.
var DefaultRemoteSecondaryFallback = []string{"9.9.9.9", "1.0.0.1"}

// DefaultLocalUpstreams is the DoT upstream race list (P4): the two
// domestic resolvers, raced concurrently, first usable answer wins.
// AliDNS 223.5.5.5 + Tencent 119.29.29.29, matching 5gpn-next's
// dot.go. The old four-entry list (101.226.4.6, 218.30.118.6,
// 180.76.76.76, 119.29.29.29) is retired: 101.226.4.6 was observed
// timing out and 180.76.76.76 returned empty NOERROR answers.
var DefaultLocalUpstreams = []string{"223.5.5.5", "119.29.29.29"}

// DefaultPublicResolvers mirrors cert.sh resolve_domain_a_records.
var DefaultPublicResolvers = []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "223.5.5.5", "114.114.114.114"}

// Config is the DNS service configuration.
//
// The original fields (DoTListen/DNSListen/Upstream/GatewayIP/CertFile/
// KeyFile) keep the meaning they had before M4. Upstream resolution
// (P4) is a single concurrent race over the domestic list only
// (D29, 5gpn-next): LocalUpstreams when set, else
// DefaultLocalUpstreams (223.5.5.5 + 119.29.29.29). RemoteUpstreams
// and the merged Upstream list are NOT raced: a foreign upstream
// can win the race with an answer that is wrong for the domestic
// GEOIP second net, and the remote leg is kept only for --set-dns
// display / diagnosis. UpstreamFunc (live, when set) supplies the
// domestic leg the same way (the runtime wires it to the manager
// snapshot's LocalUpstream).
//   - CacheSize (0 = DefaultCacheSize; the DoT cache itself is
//     bounded to DefaultDOTCacheSize regardless)
//   - MosdnsDir ("" = DefaultMosdnsDir): dir holding the legacy
//     .remote_dns/.local_dns/.public_ip/.cache_size state files
//   - PrivateCIDR ("" = DefaultPrivateCIDR): the client range
//     with full DoT access; public sources are rate-limited and
//     policy-gated instead of REFUSED outright (B1), they are never
//     given an open resolver
//   - ECSIP ("" = DefaultECSIP; "" disables ECS only if explicitly set
//     via DisableECS)
//   - PublicRatePerMin / PublicRateBurst (0 = the defaults above):
//     per-source-IP token bucket for public DoT queries; over the
//     limit the query is REFUSED and counted (see
//     Pipeline.PublicRateLimited)
type Config struct {
	DoTListen string
	DNSListen string
	Upstream  []string
	GatewayIP string
	// PublicGatewayIP is the synthesis address for public
	// (non-172.22) DoT sources: the gateway address the phone can
	// actually route to — its public IP. Empty means "follow
	// GatewayIP" (resolved in NewPipeline); deployment sets this
	// to the gateway's public IP. 172.22 clients always get
	// GatewayIP, never this.
	PublicGatewayIP string
	CertFile        string
	KeyFile         string

	RemoteUpstreams []string
	LocalUpstreams  []string
	CacheSize       int
	MosdnsDir       string
	PrivateCIDR     string
	ECSIP           string
	DisableECS      bool
	// PublicRatePerMin is the sustained public-query rate per
	// source IP (queries/minute, 0 = DefaultPublicRatePerMin).
	PublicRatePerMin int
	// PublicRateBurst is the public-query burst allowance per
	// source IP (0 = DefaultPublicRateBurst).
	PublicRateBurst int
	// UpstreamFunc, when set, re-reads the live domestic upstream
	// leg on every query (the runtime wires it to the manager
	// snapshot's LocalUpstream, so --set-dns takes effect without
	// restarting DoT). It wins over LocalUpstreams. It must return
	// the domestic leg only — never the merged local+remote list
	// (D29): the race is domestic-only.
	UpstreamFunc func() []string
	// GetCertificate, when set, serves the DoT TLS certificate
	// (a cert.KeyPair, P6): the certificate is re-checked at most
	// every 30 seconds and hot-loaded after a renewal, so the DoT
	// server never needs a restart to pick up a new certificate.
	// When unset the server loads CertFile/KeyFile once at Listen
	// (the old behaviour).
	GetCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	// Engine is the single policy engine (P1), behind the Decider
	// interface (this package cannot import internal/policy: policy
	// -> rules -> dns would cycle). EngineFunc, when set, is
	// re-read on every query so hot reloads reach DoT.
	Engine     Decider
	EngineFunc func() Decider
}

func (c Config) Validate() error {
	if c.DoTListen == "" {
		return fmt.Errorf("DoT listen address is required")
	}
	if c.DNSListen == "" {
		return fmt.Errorf("DNS listen address is required")
	}
	if c.GatewayIP != "" && net.ParseIP(c.GatewayIP) == nil {
		return fmt.Errorf("invalid gateway IP %q", c.GatewayIP)
	}
	// PublicGatewayIP is synthesised into A records, so it must
	// be an IPv4 address, not merely parseable (an IPv6 literal
	// would be silently useless — or worse, synthesised
	// nowhere — for every A query).
	if c.PublicGatewayIP != "" {
		if ip := net.ParseIP(c.PublicGatewayIP); ip == nil || ip.To4() == nil {
			return fmt.Errorf("invalid public gateway IP %q (must be IPv4)", c.PublicGatewayIP)
		}
	}
	if c.CertFile == "" || c.KeyFile == "" {
		return fmt.Errorf("TLS certificate and key are required")
	}
	// No upstream is required: the pipeline defaults to
	// DefaultLocalUpstreams (223.5.5.5 + 119.29.29.29) when none
	// is configured anywhere.
	for _, upstream := range c.Upstream {
		host, port, err := net.SplitHostPort(upstream)
		if err != nil || host == "" || port == "" {
			return fmt.Errorf("invalid DNS upstream %q", upstream)
		}
	}
	return nil
}

// WithDefaults returns a copy of c with every mosdns field filled from
// the defaults above. It does not mutate c. PublicGatewayIP is
// deliberately left unset here: empty means "follow GatewayIP",
// resolved in NewPipeline after GatewayIP itself is defaulted.
func (c Config) WithDefaults() Config {
	if c.GatewayIP == "" {
		c.GatewayIP = DefaultGatewayIP
	}
	if len(c.RemoteUpstreams) == 0 {
		c.RemoteUpstreams = append([]string(nil), DefaultRemoteUpstreams...)
	}
	if len(c.LocalUpstreams) == 0 {
		c.LocalUpstreams = append([]string(nil), DefaultLocalUpstreams...)
	}
	if c.CacheSize == 0 {
		c.CacheSize = DefaultCacheSize
	}
	if c.MosdnsDir == "" {
		c.MosdnsDir = DefaultMosdnsDir
	}
	if c.PrivateCIDR == "" {
		c.PrivateCIDR = DefaultPrivateCIDR
	}
	if c.ECSIP == "" && !c.DisableECS {
		c.ECSIP = DefaultECSIP
	}
	if c.PublicRatePerMin <= 0 {
		c.PublicRatePerMin = DefaultPublicRatePerMin
	}
	if c.PublicRateBurst <= 0 {
		c.PublicRateBurst = DefaultPublicRateBurst
	}
	return c
}

// NormalizeUpstreams de-duplicates and trims "host:port" upstreams,
// preserving order. (Pre-M4 helper, kept for callers that still
// normalise upstream lists by hand.)
func NormalizeUpstreams(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

// SplitUpstreamInput splits a comma- and/or space-separated upstream
// list the way the shell helpers do (input="${input//,/ }").
func SplitUpstreamInput(input string) []string {
	return strings.Fields(strings.ReplaceAll(input, ",", " "))
}

// NormalizeUpstreamIPs ports lib/dns.sh normalize_dns_upstreams exactly:
// each item must be a bare IP or IP:53; scheme URLs ("://") are rejected,
// non-53 ports are rejected, and the returned list holds bare IPs
// (":53" is stripped). Duplicates are preserved, as in the shell version
// (de-duplication happens later, in yaml_upstreams rendering).
// An empty result is an error, mirroring "DNS upstream list cannot be
// empty".
func NormalizeUpstreamIPs(input string) ([]string, error) {
	var out []string
	for _, item := range SplitUpstreamInput(input) {
		if strings.Contains(item, "://") {
			return nil, fmt.Errorf("encrypted or scheme DNS upstreams are unsupported by all consumers; use an IP address or IP:53: %s", item)
		}
		host, port := item, "53"
		if strings.Contains(item, ":") {
			if ip := net.ParseIP(item); ip != nil {
				// A bare IPv6 address contains colons but is one host.
				host, port = item, "53"
			} else {
				host, port = splitHostPortLoose(item)
			}
		}
		if port != "53" {
			return nil, fmt.Errorf("DNS upstream custom ports are unsupported by the Go DoT gateway; use IP or IP:53: %s", item)
		}
		if net.ParseIP(host) == nil {
			return nil, fmt.Errorf("invalid DNS upstream IP: %s", item)
		}
		out = append(out, host)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("DNS upstream list cannot be empty")
	}
	return out, nil
}

// NormalizeDNSList ports lib/dns.sh normalize_dns_list: bare IPs only,
// any other form is an error.
func NormalizeDNSList(input string) ([]string, error) {
	var out []string
	for _, item := range SplitUpstreamInput(input) {
		if net.ParseIP(item) == nil {
			return nil, fmt.Errorf("invalid DNS address: %s", item)
		}
		out = append(out, item)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("DNS list cannot be empty")
	}
	return out, nil
}

func splitHostPortLoose(item string) (host, port string) {
	// Last colon separates host and port; a bracketed IPv6 literal
	// "[::1]:53" keeps its brackets stripped here (net.ParseIP on the
	// unbracketed host still validates).
	if i := strings.LastIndex(item, ":"); i >= 0 {
		host, port = item[:i], item[i+1:]
	} else {
		host, port = item, "53"
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	return host, port
}
