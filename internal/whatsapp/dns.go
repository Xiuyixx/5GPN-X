package whatsapp

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Hand-written DNS A lookup for the WhatsApp edge, mirroring
// lib/wa-shim.py (query_a / parse_answers / resolve_edge). Only the
// standard library is used; no system resolver is consulted.

// Resolver resolves cfg.WAHost to IPv4 edge addresses with a TTL cache.
type Resolver struct {
	host      string
	port      int
	resolvers []string
	selfIPs   map[string]struct{}
	ttl       time.Duration

	// query sends one hand-written DNS A query; overridable in tests so
	// ResolveEdge can be exercised without real UDP sockets.
	query func(host, resolver string) []string

	mu       sync.Mutex
	cached   []string
	cachedAt time.Time
	now      func() time.Time // overridable in tests
}

// NewResolver builds a Resolver from a ShimConfig.
func NewResolver(cfg ShimConfig) *Resolver {
	r := &Resolver{
		host:      cfg.WAHost,
		port:      cfg.WAPort,
		resolvers: append([]string(nil), cfg.Resolvers...),
		selfIPs:   cfg.SelfIPs,
		ttl:       cfg.DNSTTL,
		now:       time.Now,
	}
	r.query = r.queryA
	return r
}

// ResolveEdge mirrors wa-shim.py resolve_edge: an IP-literal WA host is
// returned as-is unless it is a self IP; otherwise the configured
// resolvers are tried in order, results are filtered to global IPs
// excluding self IPs, and non-empty results are cached for DNSTTL.
func (r *Resolver) ResolveEdge() []string {
	if ip := net.ParseIP(r.host); ip != nil {
		if _, self := r.selfIPs[r.host]; self {
			return nil
		}
		return []string{r.host}
	}
	r.mu.Lock()
	if len(r.cached) > 0 && r.now().Sub(r.cachedAt) < r.ttl {
		out := append([]string(nil), r.cached...)
		r.mu.Unlock()
		return out
	}
	r.mu.Unlock()

	var addresses []string
	for _, resolver := range r.resolvers {
		if got := r.query(r.host, resolver); len(got) > 0 {
			addresses = got
			break
		}
	}
	clean := make([]string, 0, len(addresses))
	for _, address := range addresses {
		ip := net.ParseIP(address)
		if ip == nil {
			continue
		}
		if _, self := r.selfIPs[address]; self {
			continue
		}
		if !IsGlobalIP(ip) {
			continue
		}
		clean = append(clean, address)
	}
	if len(clean) > 0 {
		r.mu.Lock()
		r.cached = append([]string(nil), clean...)
		r.cachedAt = r.now()
		r.mu.Unlock()
	}
	return clean
}

// IsGlobalIP mirrors Python ipaddress.ip_address(...).is_global: a global
// unicast address that is not private, shared (CGNAT), loopback,
// link-local, multicast, unspecified, or in a documentation/reserved
// range. (net.IP.IsGlobalUnicast alone is not enough: it returns true
// for RFC 1918, CGNAT and documentation addresses.)
func IsGlobalIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, blocked := range reservedRanges {
		if _, n, err := net.ParseCIDR(blocked); err == nil && n.Contains(ip) {
			return false
		}
	}
	return true
}

var reservedRanges = []string{
	"100.64.0.0/10",   // CGNAT shared address space
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // TEST-NET-1 documentation
	"198.51.100.0/24", // TEST-NET-2 documentation
	"203.0.113.0/24",  // TEST-NET-3 documentation
	"198.18.0.0/15",   // benchmarking
	"2001:db8::/32",   // documentation
	"2001::/32",       // Teredo
}

// qname encodes a host as DNS wire-format labels, mirroring wa-shim.py qname.
func qname(host string) []byte {
	host = strings.TrimSuffix(host, ".")
	var out []byte
	for _, label := range strings.Split(host, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

// BuildDNSQuery builds a DNS A query packet (RD set) for host and returns
// the packet plus the question section, mirroring wa-shim.py query_a.
func BuildDNSQuery(host string, txID uint16) (packet, question []byte) {
	question = append(qname(host), 0, 1, 0, 1) // QTYPE A, QCLASS IN
	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[0:2], txID)
	binary.BigEndian.PutUint16(header[2:4], 0x0100)
	binary.BigEndian.PutUint16(header[4:6], 1)
	return append(header, question...), question
}

// skipDNSName advances offset past a DNS name, following compression
// pointers, mirroring wa-shim.py skip_name.
func skipDNSName(data []byte, offset int) int {
	for offset < len(data) {
		size := data[offset]
		if size == 0 {
			return offset + 1
		}
		if size&0xC0 == 0xC0 {
			return offset + 2
		}
		offset += int(size) + 1
	}
	return offset
}

// ParseDNSAnswers extracts IPv4 A-record answers, mirroring wa-shim.py
// parse_answers. It validates the transaction ID, the QR bit, the
// question count and that the echoed question matches.
func ParseDNSAnswers(data []byte, txID uint16, question []byte) []string {
	if len(data) < 12 {
		return nil
	}
	gotTxID := binary.BigEndian.Uint16(data[0:2])
	flags := binary.BigEndian.Uint16(data[2:4])
	questions := binary.BigEndian.Uint16(data[4:6])
	answers := binary.BigEndian.Uint16(data[6:8])
	if gotTxID != txID || flags&0x8000 == 0 || questions < 1 {
		return nil
	}
	if len(data) < 12+len(question) || !strings.EqualFold(string(data[12:12+len(question)]), string(question)) {
		return nil
	}
	offset := 12
	for i := 0; i < int(questions); i++ {
		offset = skipDNSName(data, offset) + 4
	}
	var result []string
	for i := 0; i < int(answers) && i < 64; i++ {
		offset = skipDNSName(data, offset)
		if offset+10 > len(data) {
			break
		}
		rtype := binary.BigEndian.Uint16(data[offset : offset+2])
		length := binary.BigEndian.Uint16(data[offset+8 : offset+10])
		offset += 10
		if offset+int(length) > len(data) {
			break
		}
		if rtype == 1 && length == 4 {
			result = append(result, net.IP(data[offset:offset+4]).String())
		}
		offset += int(length)
	}
	return result
}

// queryA sends one hand-written DNS A query to resolver (host[:port],
// default port 53) over UDP with a 3s timeout, mirroring query_a.
func (r *Resolver) queryA(host, resolver string) []string {
	resolverHost, resolverPort := parseHostPort(resolver, 53)
	var txID [2]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return nil
	}
	id := binary.BigEndian.Uint16(txID[:])
	packet, question := BuildDNSQuery(host, id)
	conn, err := net.DialTimeout("udp", net.JoinHostPort(resolverHost, fmt.Sprint(resolverPort)), 3*time.Second)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(packet); err != nil {
		return nil
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil
	}
	return ParseDNSAnswers(buf[:n], id, question)
}

// parseHostPort mirrors wa-shim.py hostport: "[v6]:port", "host:port" (only
// when there is exactly one colon and the port is numeric), or a bare host
// / bare IPv6 literal with defaultPort. A non-numeric port means the whole
// value is treated as the host, exactly like the Python original.
func parseHostPort(value string, defaultPort int) (string, int) {
	if strings.HasPrefix(value, "[") {
		if idx := strings.Index(value, "]:"); idx >= 0 {
			host := value[1:idx]
			if port, err := strconv.Atoi(value[idx+2:]); err == nil {
				return host, port
			}
			return host, defaultPort
		}
	}
	if host, portStr, ok := strings.Cut(value, ":"); ok && strings.Count(value, ":") == 1 {
		if port, err := strconv.Atoi(portStr); err == nil {
			return host, port
		}
	}
	return value, defaultPort
}
