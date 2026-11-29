package cert

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

// PublicResolvers is the resolver list resolve_domain_a_records in cert.sh
// queries with dig, in order.
var PublicResolvers = []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "223.5.5.5", "114.114.114.114"}

// Resolver resolves A records for a domain.
type Resolver interface {
	ResolveA(ctx context.Context, domain string) ([]net.IP, error)
}

// DNSResolver queries the public resolvers with miekg/dns (the Go
// equivalent of `dig +time=2 +tries=1 +short A <domain> @<resolver>`),
// then falls back to the system resolver (the Go equivalent of
// `getent ahostsv4 <domain>`).
type DNSResolver struct {
	// Resolvers overrides PublicResolvers.
	Resolvers []string
	// Timeout per query. Default 2s, matching dig +time=2.
	Timeout time.Duration
	// Fallback is consulted after the public resolvers. Nil disables it.
	// Default SystemResolver.
	Fallback Resolver
}

// NewDNSResolver returns a DNSResolver with the shell original's defaults.
func NewDNSResolver() *DNSResolver {
	return &DNSResolver{Resolvers: PublicResolvers, Timeout: 2 * time.Second, Fallback: SystemResolver{}}
}

func (r *DNSResolver) resolvers() []string {
	if len(r.Resolvers) > 0 {
		return r.Resolvers
	}
	return PublicResolvers
}

func (r *DNSResolver) timeout() time.Duration {
	if r.Timeout > 0 {
		return r.Timeout
	}
	return 2 * time.Second
}

func (r *DNSResolver) fallback() Resolver {
	if r.Fallback != nil {
		return r.Fallback
	}
	return SystemResolver{}
}

// ResolveA queries each public resolver in order and appends the system
// resolver results, mirroring the dig loop followed by the getent fallback.
func (r *DNSResolver) ResolveA(ctx context.Context, domain string) ([]net.IP, error) {
	var out []net.IP
	client := &mdns.Client{Timeout: r.timeout()}
	for _, resolver := range r.resolvers() {
		msg := new(mdns.Msg)
		msg.SetQuestion(mdns.Fqdn(domain), mdns.TypeA)
		resp, _, err := client.ExchangeContext(ctx, msg, net.JoinHostPort(resolver, "53"))
		if err != nil || resp == nil {
			continue
		}
		for _, ans := range resp.Answer {
			if a, ok := ans.(*mdns.A); ok {
				out = append(out, a.A)
			}
		}
	}
	ips, err := r.fallback().ResolveA(ctx, domain)
	out = append(out, ips...)
	return out, err
}

// SystemResolver resolves via the system resolver (getent ahostsv4
// equivalent: IPv4 only).
type SystemResolver struct{}

func (SystemResolver) ResolveA(ctx context.Context, domain string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip4", domain)
}

// ResolveDomainARecords mirrors resolve_domain_a_records in cert.sh:
// all A records for the domain, deduplicated, order preserved, IPv4 only.
// A resolver error does not abort collection, matching the `|| true`
// guards in the shell original.
func ResolveDomainARecords(ctx context.Context, domain string, r Resolver) ([]string, error) {
	if domain == "" {
		return nil, nil
	}
	if r == nil {
		r = NewDNSResolver()
	}
	ips, err := r.ResolveA(ctx, domain)
	seen := make(map[string]struct{})
	var out []string
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		s := v4.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out, err
}

// DomainResolvesToPublicIP mirrors domain_resolves_to_public_ip in cert.sh:
// true when any A record of domain equals expectedIP. Empty inputs never
// match, as in the shell original.
func DomainResolvesToPublicIP(ctx context.Context, domain, expectedIP string, r Resolver) bool {
	if domain == "" || expectedIP == "" {
		return false
	}
	records, _ := ResolveDomainARecords(ctx, domain, r)
	for _, ip := range records {
		if ip == expectedIP {
			return true
		}
	}
	return false
}

// publicIPServices mirrors the curl fallbacks in get_public_ip (common.sh):
// api.ipify.org, ifconfig.me, icanhazip.com, each with a 10s timeout.
// It is a variable so tests can point it at a local server.
var publicIPServices = []string{
	"https://api.ipify.org",
	"https://ifconfig.me",
	"https://icanhazip.com",
}

// publicIPSrcRe extracts the `src <ip>` field from `ip route get` output,
// mirroring the grep -oP 'src \K[\d.]+' fallback in get_public_ip.
var publicIPSrcRe = regexp.MustCompile(`src ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)`)

func isIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil
}

// detectPublicIP mirrors get_public_ip in common.sh: try the HTTPS IP
// echo services (IPv4 only, like curl -4), then fall back to
// `ip route get 1.1.1.1` and parse the src address.
func detectPublicIP(ctx context.Context, exec Executor) (string, error) {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", addr)
		},
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
	for _, u := range publicIPServices {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		if err != nil {
			continue
		}
		if ip := strings.TrimSpace(string(body)); isIPv4(ip) {
			return ip, nil
		}
	}
	if exec != nil {
		if out, err := exec.Run(ctx, "ip", "route", "get", "1.1.1.1"); err == nil {
			if m := publicIPSrcRe.FindStringSubmatch(out); m != nil {
				return m[1], nil
			}
		}
	}
	return "", errors.New("Failed to detect public IPv4 address. Please set PUBLIC_IP manually.")
}

// Diagnostics mirrors certbot_diagnostics in cert.sh. The ss line is omitted
// when ss is not installed, as in the shell original.
func (m *Manager) Diagnostics(ctx context.Context) string {
	cfg := m.Config.withDefaults()
	records, _ := ResolveDomainARecords(ctx, cfg.Domain, m.resolver())
	resolved := strings.Join(records, ",")
	if resolved == "" {
		resolved = "无"
	}
	domain := cfg.Domain
	if domain == "" {
		domain = "未知"
	}
	publicIP := cfg.PublicIP
	if publicIP == "" {
		publicIP = "未知"
	}
	certbot, err := m.exec().LookPath(cfg.CertbotBinary)
	if err != nil {
		certbot = "missing"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "诊断: domain=%s\n", domain)
	fmt.Fprintf(&b, "诊断: public_ip=%s\n", publicIP)
	fmt.Fprintf(&b, "诊断: resolved=%s\n", resolved)
	fmt.Fprintf(&b, "诊断: certbot=%s\n", certbot)
	if _, err := m.exec().LookPath("ss"); err == nil {
		out, _ := m.exec().Run(ctx, "ss", "-H", "-ltnp", "sport = :80")
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) > 3 {
			lines = lines[:3]
		}
		var collapsed []string
		for _, line := range lines {
			if line == "" {
				continue
			}
			collapsed = append(collapsed, strings.Join(strings.Fields(line), " "))
		}
		fmt.Fprintf(&b, "诊断: tcp80_listen=%s\n", strings.Join(collapsed, ";"))
	}
	return strings.TrimSuffix(b.String(), "\n")
}
