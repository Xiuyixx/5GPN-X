// Package fw maintains this project's own nftables rules (P4,
// 5gpn-next internal/fw model, adapted: the phone reaches the
// gateway from a public IP).
//
// It only touches the project-owned `inet fgpn` table, never any
// other table or chain, so it cannot disturb Docker, fail2ban, or
// the operator's own firewall. The runtime calls
// EnsureIngressRestrictions at startup (idempotent reconciliation:
// loopback accept + per-port client allow, and removal of any
// stale public drop on a gateway/DoT port) and re-checks the QUIC
// accept rule on a 2-minute ticker; the installer-time host
// firewall (internal/host) is a different layer (SSH detection,
// egress marking, preserve/auto/managed modes) and must not invent
// a second ingress model — its auto mode delegates to this package.
//
// Why there is no public drop here, unlike 5gpn-next: upstream's
// phone is a 172.22.0.0/16 source (carrier定向内网卡), so its
// client-only allow + public drop is correct there. 5GPN-X has no
// such link: the phone arrives from a public IP, and a drop on
// :80/:443/:853 would darken it entirely (the 2026-11-28 outage:
// a manually deleted :853 drop came back on the next gateway
// restart because this reconcile re-added it). Admission is
// enforced at the application layer instead — the DoT per-IP rate
// limit + policy gating, and the gateway/QUIC SNI-only dial behind
// the policy decision + self-connection guard — never by dropping
// the port.
//
// All nft invocations go through Runner (DefaultRunner runs the
// real `nft` binary with a 5s timeout); tests inject a fake.
package fw

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	tableName = "inet fgpn"
	chainName = "input"
	// quicComment marks the QUIC-takeover accept rule this package owns.
	quicComment = "5gpn-quic-takeover"
	cmdTimeout  = 5 * time.Second
	// DefaultClientCIDR is the transparent-proxy client range.
	DefaultClientCIDR = "172.22.0.0/16"
)

// Runner runs one nft invocation and returns its combined output.
type Runner interface {
	Run(ctx context.Context, args ...string) (string, error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(c, "nft", args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("nft %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// DefaultRunner is the production nft runner. Tests replace it.
var DefaultRunner Runner = execRunner{}

// EnsureIngressRestrictions reconciles "loopback accept +
// client allow" for the given ports in the fgpn table, and
// removes any stale public drop on those ports.
//
// A fresh install has no fgpn table at all (the old installer never
// created one — that is why the 2026-11-28 server review found an
// empty INPUT chain and no ingress rules anywhere), so the table and
// chain are created first; both creates are idempotent. Every later
// run is a no-op when the rules already exist, judged by the ports
// the rules actually cover, not by their comments.
//
// There is deliberately no public drop: the phone reaches the
// gateway from a public IP (see the package doc), so a drop on a
// gateway/DoT port would block the very clients the gateway serves.
// Older builds wrote one (`5gpn-runtime-deny-*`, and the
// upstream-style `5gpn-deny-public-*` / installer `5gpn-auto`
// variants); this reconcile deletes those rules whenever it finds
// them on a listed port, so a restart or upgrade heals a server
// that still carries them instead of restoring the outage. Only
// rules carrying our own deny comments are deleted, and only when
// every port they cover is a listed port for that protocol — an
// operator's own drop, or a set rule that also covers an unlisted
// port, is left alone.
func EnsureIngressRestrictions(ctx context.Context, clientCIDR string, tcpPorts, udpPorts []int) (bool, error) {
	return EnsureIngressRestrictionsWithRunner(ctx, DefaultRunner, clientCIDR, tcpPorts, udpPorts)
}

// EnsureIngressRestrictionsWithRunner is EnsureIngressRestrictions
// with an explicit runner (host auto mode adapts its Executor).
func EnsureIngressRestrictionsWithRunner(ctx context.Context, r Runner, clientCIDR string, tcpPorts, udpPorts []int) (bool, error) {
	pfx, err := netip.ParsePrefix(clientCIDR)
	if err != nil {
		return false, fmt.Errorf("客户端网段无效: %w", err)
	}
	family := "ip"
	if pfx.Addr().Is6() {
		family = "ip6"
	}
	cidr := pfx.Masked().String()
	if err := ensureTableChain(ctx, r); err != nil {
		return false, err
	}
	rules, err := listChain(ctx, r)
	if err != nil {
		return false, err
	}
	changed := false
	hasComment := func(comments ...string) bool {
		for _, rule := range rules {
			for _, comment := range comments {
				if strings.Contains(rule.text, `comment "`+comment+`"`) {
					return true
				}
			}
		}
		return false
	}
	hasLoopbackAccept := func() bool {
		for _, rule := range rules {
			if strings.Contains(rule.text, `comment "5gpn-loopback"`) ||
				(strings.Contains(rule.text, `iif "lo"`) && strings.Contains(rule.text, "accept")) ||
				(strings.Contains(rule.text, `iifname "lo"`) && strings.Contains(rule.text, "accept")) {
				return true
			}
		}
		return false
	}

	// Loopback first: a stray source-less drop would otherwise
	// swallow local access to 127.0.0.1:853/:443/:20443 (the input
	// hook also applies to lo).
	if !hasLoopbackAccept() {
		if _, err := r.Run(ctx, "insert", "rule", "inet", "fgpn", chainName,
			"iif", "lo", "accept", "comment", `"5gpn-loopback"`); err != nil {
			return changed, err
		}
		changed = true
	}

	// Judge by the ports the rules actually cover, not by comment,
	// so a changed listen port is not missed because an old
	// comment still exists.
	portAllowed := func(proto string, port int) bool {
		for _, rule := range rules {
			if ruleAllowsPort(rule.text, cidr, proto, port) {
				return true
			}
		}
		return false
	}

	tcpListed := cleanPorts(tcpPorts)
	udpListed := cleanPorts(udpPorts)
	for _, port := range tcpListed {
		allowComment := "5gpn-runtime-allow-tcp-" + strconv.Itoa(port)
		if !hasComment(allowComment) && !portAllowed("tcp", port) {
			if _, err := r.Run(ctx, "insert", "rule", "inet", "fgpn", chainName,
				family, "saddr", cidr, "tcp", "dport", strconv.Itoa(port), "accept",
				"comment", `"`+allowComment+`"`); err != nil {
				return changed, err
			}
			changed = true
		}
	}
	for _, port := range udpListed {
		allowComment := "5gpn-runtime-allow-udp-" + strconv.Itoa(port)
		allowCovered := hasComment(allowComment) || portAllowed("udp", port)
		if port == 443 && hasComment(quicComment) {
			allowCovered = true
		}
		if !allowCovered {
			if _, err := r.Run(ctx, "insert", "rule", "inet", "fgpn", chainName,
				family, "saddr", cidr, "udp", "dport", strconv.Itoa(port), "accept",
				"comment", `"`+allowComment+`"`); err != nil {
				return changed, err
			}
			changed = true
		}
	}
	// Delete stale public drops on the listed ports (see the doc
	// above): handles come from the listing taken at the start of
	// this run, and nft handles stay valid across the inserts
	// above, so no re-list is needed.
	if deleted, err := removeStalePublicDrops(ctx, r, rules, tcpListed, udpListed); err != nil {
		return changed, err
	} else if deleted {
		changed = true
	}
	return changed, nil
}

// removeStalePublicDrops deletes our own old public-drop rules
// (EnsureIngressRestrictions doc) covering only listed ports,
// by handle. An operator's own drop, or a set rule that also
// covers an unlisted port, is left alone.
func removeStalePublicDrops(ctx context.Context, r Runner, rules []rule, tcpPorts, udpPorts []int) (bool, error) {
	tcpListed := make(map[int]bool, len(tcpPorts))
	for _, p := range tcpPorts {
		tcpListed[p] = true
	}
	udpListed := make(map[int]bool, len(udpPorts))
	for _, p := range udpPorts {
		udpListed[p] = true
	}
	changed := false
	for _, rule := range rules {
		if rule.handle == "" || !stalePublicDrop(rule.text, tcpListed, udpListed) {
			continue
		}
		if _, err := r.Run(ctx, "delete", "rule", "inet", "fgpn", chainName, "handle", rule.handle); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

// stalePublicDrop reports whether text is one of this project's
// old public-drop rules whose every covered port is in the listed
// set for its protocol.
func stalePublicDrop(text string, tcpListed, udpListed map[int]bool) bool {
	if strings.Contains(text, "saddr") || !strings.Contains(text, "drop") {
		return false
	}
	if !strings.Contains(text, "5gpn-runtime-deny-") &&
		!strings.Contains(text, "5gpn-deny-public-") &&
		!strings.Contains(text, "5gpn-auto") {
		return false
	}
	for _, proto := range []string{"tcp", "udp"} {
		ports, ok := dportPorts(text, proto)
		if !ok {
			continue
		}
		listed := tcpListed
		if proto == "udp" {
			listed = udpListed
		}
		for _, p := range ports {
			if !listed[p] {
				return false
			}
		}
		return true
	}
	return false
}

// ensureTableChain creates `table inet fgpn` and its input chain
// when missing. `nft add` fails when the object already exists, so
// a create error is only fatal when the object still cannot be
// listed afterwards.
func ensureTableChain(ctx context.Context, r Runner) error {
	if _, err := r.Run(ctx, "list", "table", "inet", "fgpn"); err == nil {
		return ensureChain(ctx, r)
	}
	if _, err := r.Run(ctx, "add", "table", "inet", "fgpn"); err != nil {
		if _, err2 := r.Run(ctx, "list", "table", "inet", "fgpn"); err2 != nil {
			return fmt.Errorf("create table inet fgpn: %w", err)
		}
	}
	return ensureChain(ctx, r)
}

func ensureChain(ctx context.Context, r Runner) error {
	if _, err := r.Run(ctx, "list", "chain", "inet", "fgpn", chainName); err == nil {
		return nil
	}
	if _, err := r.Run(ctx, "add", "chain", "inet", "fgpn", chainName,
		"{", "type", "filter", "hook", "input", "priority", "-10;", "policy", "accept;", "}"); err != nil {
		if _, err2 := r.Run(ctx, "list", "chain", "inet", "fgpn", chainName); err2 != nil {
			return fmt.Errorf("create chain inet fgpn input: %w", err)
		}
	}
	return nil
}

// EnsureQUICAccept lets client QUIC (UDP 443) reach the gateway
// listener. It is idempotent: already-allowed changes nothing. Any
// legacy client-scope UDP 443 reject rules (5gpn-dns-quic /
// 5gpn-android-quic) are removed — accept first, then delete, so
// there is never a window with neither.
func EnsureQUICAccept(ctx context.Context, clientCIDR string) (bool, error) {
	return EnsureQUICAcceptWithRunner(ctx, DefaultRunner, clientCIDR)
}

// EnsureQUICAcceptWithRunner is EnsureQUICAccept with an explicit runner.
func EnsureQUICAcceptWithRunner(ctx context.Context, r Runner, clientCIDR string) (bool, error) {
	if err := ensureTableChain(ctx, r); err != nil {
		return false, err
	}
	rules, err := listChain(ctx, r)
	if err != nil {
		return false, err
	}
	var rejectHandles []string
	hasAccept := false
	for _, rule := range rules {
		switch {
		case strings.Contains(rule.text, `comment "`+quicComment+`"`):
			if strings.Contains(rule.text, "accept") {
				hasAccept = true
			}
		case strings.Contains(rule.text, `comment "5gpn-dns-quic"`),
			strings.Contains(rule.text, `comment "5gpn-android-quic"`):
			if rule.handle != "" {
				rejectHandles = append(rejectHandles, rule.handle)
			}
		}
	}
	changed := false
	if !hasAccept {
		if err := addQUICAccept(ctx, r, clientCIDR); err != nil {
			return false, err
		}
		changed = true
	}
	for _, h := range rejectHandles {
		if _, err := r.Run(ctx, "delete", "rule", "inet", "fgpn", chainName, "handle", h); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

// RestoreQUICReject restores "reject UDP 443" when QUIC takeover is
// off: the listener is gone, and silently dropping client QUIC
// (no ICMP) leaves clients hanging instead of falling back to TCP.
func RestoreQUICReject(ctx context.Context, clientCIDR string) (bool, error) {
	return RestoreQUICRejectWithRunner(ctx, DefaultRunner, clientCIDR)
}

// RestoreQUICRejectWithRunner is RestoreQUICReject with an explicit runner.
func RestoreQUICRejectWithRunner(ctx context.Context, r Runner, clientCIDR string) (bool, error) {
	if err := ensureTableChain(ctx, r); err != nil {
		return false, err
	}
	rules, err := listChain(ctx, r)
	if err != nil {
		return false, err
	}
	var acceptHandles []string
	hasReject := false
	for _, rule := range rules {
		switch {
		case strings.Contains(rule.text, `comment "5gpn-dns-quic"`):
			hasReject = true
		case strings.Contains(rule.text, `comment "`+quicComment+`"`):
			if rule.handle != "" {
				acceptHandles = append(acceptHandles, rule.handle)
			}
		}
	}
	changed := false
	if !hasReject {
		pfx, perr := netip.ParsePrefix(clientCIDR)
		family := "ip"
		cidr := clientCIDR
		if perr == nil {
			if pfx.Addr().Is6() {
				family = "ip6"
			}
			cidr = pfx.Masked().String()
		}
		// insert puts the client rule first in the chain.
		if _, err := r.Run(ctx, "insert", "rule", "inet", "fgpn", chainName,
			family, "saddr", cidr, "udp", "dport", "443",
			"reject", "with", "icmp", "port-unreachable",
			"comment", `"5gpn-dns-quic"`); err != nil {
			return false, err
		}
		changed = true
	}
	for _, h := range acceptHandles {
		if _, err := r.Run(ctx, "delete", "rule", "inet", "fgpn", chainName, "handle", h); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

// LegacyFilterDropWarning checks the host's own `inet filter input`
// chain: nftables applies every base chain, so a drop-by-default
// filter table drops client packets even when fgpn accepts them.
// It returns a non-empty warning when that chain is policy drop
// and has no client-CIDR accept for the gateway TCP ports; "" means
// no conflict. Errors reading the chain are returned (callers log
// them, never fail startup over them).
func LegacyFilterDropWarning(ctx context.Context, clientCIDR string, tcpPorts []int) (string, error) {
	return LegacyFilterDropWarningWithRunner(ctx, DefaultRunner, clientCIDR, tcpPorts)
}

// LegacyFilterDropWarningWithRunner is LegacyFilterDropWarning with
// an explicit runner.
func LegacyFilterDropWarningWithRunner(ctx context.Context, r Runner, clientCIDR string, tcpPorts []int) (string, error) {
	pfx, err := netip.ParsePrefix(clientCIDR)
	if err != nil {
		return "", fmt.Errorf("客户端网段无效: %w", err)
	}
	cidr := pfx.Masked().String()
	rules, policyDrop, err := listTableChainWithMeta(ctx, r, "inet", "filter", chainName)
	if err != nil {
		// No filter table at all (the common case: nftables is
		// otherwise empty) is not a conflict.
		return "", nil
	}
	if !policyDrop {
		return "", nil
	}
	for _, port := range cleanPorts(tcpPorts) {
		allowed := false
		for _, rule := range rules {
			if ruleAllowsPort(rule.text, cidr, "tcp", port) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Sprintf("host inet filter input is policy drop and has no %s accept for TCP %d: client traffic may still be dropped despite the fgpn table", cidr, port), nil
		}
	}
	return "", nil
}

type rule struct {
	text   string
	handle string
}

func listChain(ctx context.Context, r Runner) ([]rule, error) {
	return listTableChain(ctx, r, "inet", "fgpn", chainName)
}

func listTableChain(ctx context.Context, r Runner, fam, tbl, ch string) ([]rule, error) {
	rules, _, err := listTableChainWithMeta(ctx, r, fam, tbl, ch)
	return rules, err
}

func listTableChainWithMeta(ctx context.Context, r Runner, fam, tbl, ch string) ([]rule, bool, error) {
	out, err := r.Run(ctx, "-a", "list", "chain", fam, tbl, ch)
	if err != nil {
		return nil, false, fmt.Errorf("读取 %s %s %s 失败: %w", fam, tbl, ch, err)
	}
	var rules []rule
	policyDrop := false
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "type ") {
			if strings.Contains(line, "policy drop") {
				policyDrop = true
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "table ") ||
			strings.HasPrefix(line, "chain ") || line == "}" {
			continue
		}
		rl := rule{text: line}
		if i := strings.LastIndex(line, "# handle "); i >= 0 {
			rl.handle = strings.TrimSpace(line[i+len("# handle "):])
			rl.text = strings.TrimSpace(line[:i])
		}
		rules = append(rules, rl)
	}
	return rules, policyDrop, sc.Err()
}

// ruleAllowsPort reports whether an nft rule already allows cidr on proto/port
// (single port or a { a, b } set).
func ruleAllowsPort(text, cidr, proto string, port int) bool {
	if !strings.Contains(text, cidr) || !strings.Contains(text, "accept") {
		return false
	}
	return dportMatches(text, proto, port)
}

func dportMatches(text, proto string, port int) bool {
	ports, ok := dportPorts(text, proto)
	if !ok {
		return false
	}
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}

// dportPorts extracts the ports a rule's "proto dport" clause
// covers (one port, or every member of a { a, b } set). ok is
// false when the rule has no such clause.
func dportPorts(text, proto string) (ports []int, ok bool) {
	key := proto + " dport "
	idx := strings.Index(text, key)
	if idx < 0 {
		return nil, false
	}
	rest := strings.TrimSpace(text[idx+len(key):])
	if strings.HasPrefix(rest, "{") {
		end := strings.IndexByte(rest, '}')
		if end < 0 {
			return nil, false
		}
		for _, tok := range strings.FieldsFunc(rest[1:end], func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		}) {
			p, err := strconv.Atoi(tok)
			if err != nil {
				return nil, false
			}
			ports = append(ports, p)
		}
		return ports, true
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return nil, false
	}
	p, err := strconv.Atoi(fields[0])
	if err != nil {
		return nil, false
	}
	return []int{p}, true
}

func cleanPorts(in []int) []int {
	seen := make(map[int]struct{}, len(in))
	out := make([]int, 0, len(in))
	for _, p := range in {
		if p < 1 || p > 65535 {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func addQUICAccept(ctx context.Context, r Runner, clientCIDR string) error {
	pfx, err := netip.ParsePrefix(clientCIDR)
	family := "ip"
	cidr := clientCIDR
	if err == nil {
		if pfx.Addr().Is6() {
			family = "ip6"
		}
		cidr = pfx.Masked().String()
	}
	// insert puts the client accept first in the chain.
	_, err = r.Run(ctx, "insert", "rule", "inet", "fgpn", chainName,
		family, "saddr", cidr, "udp", "dport", "443", "accept",
		"comment", `"`+quicComment+`"`)
	return err
}
