package host

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/fw"
)

// FirewallMode is a firewall mode from resolve_firewall_mode.
type FirewallMode string

// Firewall modes. preserve is the default: the host INPUT firewall is
// never touched.
const (
	FirewallPreserve FirewallMode = "preserve"
	FirewallAuto     FirewallMode = "auto"
	FirewallManaged  FirewallMode = "managed"
)

// ResolveFirewallMode mirrors resolve_firewall_mode in lib/host-setup.sh.
// env is the raw FIREWALL_MODE value. The second return value reports
// whether an unknown FIREWALL_MODE was warned about. Managed mode is never
// inferred: an empty value means preserve.
func ResolveFirewallMode(env string) (FirewallMode, bool) {
	switch env {
	case string(FirewallPreserve):
		return FirewallPreserve, false
	case string(FirewallAuto):
		return FirewallAuto, false
	case string(FirewallManaged):
		return FirewallManaged, false
	case "":
		return FirewallPreserve, false
	default:
		return FirewallPreserve, true
	}
}

// resolveFirewallMode resolves the mode, warning on an unknown value.
func (m *Manager) resolveFirewallMode() FirewallMode {
	mode, warned := ResolveFirewallMode(m.cfg().FirewallMode)
	if warned {
		m.log().Warn(fmt.Sprintf("Unknown FIREWALL_MODE='%s'; using preserve", m.cfg().FirewallMode))
	}
	return mode
}

// isDigits reports whether s is a non-empty run of ASCII digits, mirroring
// the shell's ^[0-9]+$ test.
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// parsePort parses a decimal port number, rejecting anything that is not
// all digits.
func parsePort(s string) (int, bool) {
	if !isDigits(s) {
		return 0, false
	}
	p, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return p, true
}

// ParseSSHPorts mirrors detect_ssh_ports in lib/host-setup.sh: the union
// of the current session's server port (last field of SSH_CONNECTION),
// sshd's configured ports (sshd -T output) and the ports sshd actually
// listens on (ss -H -lntp output), sorted and deduplicated. It returns
// nil when nothing was found; callers fall back to port 22.
func ParseSSHPorts(sshConnection, sshdTOutput, ssOutput string) []int {
	found := map[int]bool{}
	add := func(s string) {
		if p, ok := parsePort(s); ok {
			found[p] = true
		}
	}
	if fields := strings.Fields(sshConnection); len(fields) > 0 {
		add(fields[len(fields)-1])
	}
	for _, line := range strings.Split(sshdTOutput, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "port" {
			add(fields[1])
		}
	}
	for _, line := range strings.Split(ssOutput, "\n") {
		if !strings.Contains(line, `"sshd"`) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		addr := fields[3]
		if idx := strings.LastIndex(addr, ":"); idx >= 0 {
			add(addr[idx+1:])
		}
	}
	if len(found) == 0 {
		return nil
	}
	ports := make([]int, 0, len(found))
	for p := range found {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports
}

// FormatSSHPorts renders a detected port list as the shell does
// (comma-joined, sorted); with no ports detected it returns "22".
func FormatSSHPorts(ports []int) string {
	if len(ports) == 0 {
		return "22"
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

// DetectSSHPorts runs detect_ssh_ports: probe the current SSH session,
// sshd's configuration and its listening sockets. Command failures are
// ignored (the shell's process substitutions yield nothing then), and an
// empty result falls back to port 22.
func (m *Manager) DetectSSHPorts(ctx context.Context) string {
	sshConn, _ := m.lookupEnv("SSH_CONNECTION")
	sshdOut, _ := m.exec().Run(ctx, "sshd", "-T")
	ssOut, _ := m.exec().Run(ctx, "ss", "-H", "-lntp")
	return FormatSSHPorts(ParseSSHPorts(sshConn, sshdOut, ssOut))
}

// PreserveHints mirrors firewall_preserve_hints: it logs the ports the
// operator must open by hand and returns the lines, so callers (and the
// auto-mode no-firewall fallback) can reuse them.
func (m *Manager) PreserveHints(sshPorts string) []string {
	lines := []string{
		"FIREWALL_MODE=preserve: leaving the existing host firewall untouched.",
		fmt.Sprintf("Make sure these inbound ports are open (SSH detected on: %s):", sshPorts),
		fmt.Sprintf("  TCP %s (SSH), 853 (DoT), 8111 (iOS profile)", sshPorts),
		"  Publicly reachable: TCP 80/443 and UDP 443 (gateway; admission enforced at the application layer)",
		"  Recommended: per-IP rate limit 10000 qps on DoT 853",
		"  TCP 80 must be reachable while Let's Encrypt issues/renews the cert.",
	}
	for _, line := range lines {
		m.log().Info(line)
	}
	return lines
}

// SetupFirewall mirrors setup_firewall in lib/host-setup.sh: ensure the
// egress user, detect the SSH ports, always apply the egress-marking rules,
// then dispatch on the firewall mode. Managed mode must have the SSH
// ports in its accept set first — they are part of the generated ruleset
// (see ManagedNFTConfig / managedApplyIPTables).
func (m *Manager) SetupFirewall(ctx context.Context) error {
	m.log().Info("Configuring firewall...")
	m.EnsureProxyUser(ctx)
	mode := m.resolveFirewallMode()
	sshPorts := m.DetectSSHPorts(ctx)
	m.log().Info(fmt.Sprintf("Firewall mode: %s (detected SSH port(s): %s)", mode, sshPorts))
	if err := m.ApplyExitRules(ctx); err != nil {
		return err
	}
	switch mode {
	case FirewallPreserve:
		m.PreserveHints(sshPorts)
	case FirewallAuto:
		if err := m.AutoAllow(ctx, sshPorts); err != nil {
			return err
		}
	case FirewallManaged:
		if err := m.ManagedApply(ctx, sshPorts); err != nil {
			m.log().Warn("Managed firewall failed; inspect live rules and pre-install backups before retrying.")
			return err
		}
	}
	m.log().OK("Firewall configured (gateway ports 80/443/853 publicly reachable; admission enforced at the application layer)")
	return nil
}

// ufwActivePattern mirrors `ufw status | grep -q '^Status: active'`.
var ufwActivePattern = regexp.MustCompile(`(?m)^Status: active`)

// AutoAllow mirrors firewall_auto_allow: incrementally allow the needed
// ports in the existing firewall, never flushing anything. Backend order
// matches the shell: active UFW, then running firewalld, then the
// fgpn nftables table (P4: the single ingress model — the old code
// inserted accepts into the host's `inet filter input` chain, a
// second ingress model that left no drop behind and never matched
// what the runtime reconciles), then iptables (same), and finally a
// warning plus the preserve hints when no known firewall is present.
//
// The nft branch delegates to fw.EnsureIngressRestrictions (client
// allow for TCP 80/443/853 and UDP 443, no public drop — the phone
// reaches the gateway from a public IP); SSH and the iOS profile
// port 8111 stay publicly reachable and are persisted
// in the replay unit (which execs `5gpn-go fw-allow`). When nft is
// missing entirely the iptables branch below still applies.
func (m *Manager) AutoAllow(ctx context.Context, sshPorts string) error {
	cfg := m.cfg()
	// UFW / firewalld keep their old public allows (SSH, 853, 8111);
	// only the nft backend moves to the fgpn model below.
	tcpList := strings.Split(sshPorts+",853,8111", ",")
	nets := m.clientNets()

	if _, err := m.exec().LookPath("ufw"); err == nil {
		if out, err := m.exec().Run(ctx, "ufw", "status"); err == nil && ufwActivePattern.MatchString(out) {
			m.log().Info("FIREWALL_MODE=auto: adding allow rules to the active UFW profile...")
			for _, p := range tcpList {
				_, _ = m.exec().Run(ctx, "ufw", "allow", p+"/tcp")
			}
			for _, net := range nets {
				_, _ = m.exec().Run(ctx, "ufw", "allow", "from", net, "to", "any", "port", "80,443", "proto", "tcp")
				_, _ = m.exec().Run(ctx, "ufw", "allow", "from", net, "to", "any", "port", "443", "proto", "udp")
			}
			return nil
		}
	}
	if _, err := m.exec().LookPath("firewall-cmd"); err == nil {
		if _, err := m.exec().Run(ctx, "firewall-cmd", "--state"); err == nil {
			m.log().Info("FIREWALL_MODE=auto: adding ports to the running firewalld zone...")
			for _, p := range tcpList {
				_, _ = m.exec().Run(ctx, "firewall-cmd", "--permanent", "--add-port="+p+"/tcp")
			}
			for _, net := range nets {
				for _, rule := range firewalldRichRules(net) {
					_, _ = m.exec().Run(ctx, "firewall-cmd", "--permanent", "--add-rich-rule", rule)
				}
			}
			_, _ = m.exec().Run(ctx, "firewall-cmd", "--reload")
			return nil
		}
	}
	if _, err := m.exec().LookPath("nft"); err == nil {
		m.log().Info("FIREWALL_MODE=auto: ensuring fgpn ingress rules (loopback + client allow, no public drop)...")
		if err := m.applyAutoAllowNFT(ctx, sshPorts, cfg.ClientNet); err != nil {
			m.log().Warn(fmt.Sprintf("FIREWALL_MODE=auto: fgpn ensure failed (%v); falling back to iptables.", err))
		} else {
			if err := m.WriteAutoAllowPersistence(ctx, sshPorts, cfg.ClientNet); err != nil {
				return err
			}
			return nil
		}
	}
	if _, err := m.exec().LookPath("iptables"); err == nil {
		m.log().Info("FIREWALL_MODE=auto: inserting iptables INPUT accept rules (persisted across reboots)...")
		if err := m.WriteAutoAllowPersistence(ctx, sshPorts, cfg.ClientNet); err != nil {
			return err
		}
		m.applyAutoAllowIPTables(ctx, sshPorts, cfg.ClientNet)
		return nil
	}
	m.log().Warn("FIREWALL_MODE=auto: no known firewall found; nothing to change.")
	m.PreserveHints(sshPorts)
	return nil
}

// ApplyAutoAllow replays the auto-mode firewall allows in Go (U3):
// the boot-time `5gpn-go fw-allow` entry point and the shared core
// of AutoAllow. It applies the rules for whichever backend is
// present (active UFW, running firewalld, nftables fgpn table, then
// iptables) and returns an error only when no known firewall is
// found. No script is generated or executed: every rule is applied
// through direct nft/iptables/ufw/firewall-cmd invocations.
func (m *Manager) ApplyAutoAllow(ctx context.Context, sshPorts, clientNets string) error {
	tcpList := strings.Split(sshPorts+",853,8111", ",")
	nets := m.clientNetsFrom(clientNets)

	if _, err := m.exec().LookPath("ufw"); err == nil {
		if out, err := m.exec().Run(ctx, "ufw", "status"); err == nil && ufwActivePattern.MatchString(out) {
			for _, p := range tcpList {
				_, _ = m.exec().Run(ctx, "ufw", "allow", p+"/tcp")
			}
			for _, net := range nets {
				_, _ = m.exec().Run(ctx, "ufw", "allow", "from", net, "to", "any", "port", "80,443", "proto", "tcp")
				_, _ = m.exec().Run(ctx, "ufw", "allow", "from", net, "to", "any", "port", "443", "proto", "udp")
			}
			return nil
		}
	}
	if _, err := m.exec().LookPath("firewall-cmd"); err == nil {
		if _, err := m.exec().Run(ctx, "firewall-cmd", "--state"); err == nil {
			for _, p := range tcpList {
				_, _ = m.exec().Run(ctx, "firewall-cmd", "--permanent", "--add-port="+p+"/tcp")
			}
			for _, net := range nets {
				for _, rule := range firewalldRichRules(net) {
					_, _ = m.exec().Run(ctx, "firewall-cmd", "--permanent", "--add-rich-rule", rule)
				}
			}
			_, _ = m.exec().Run(ctx, "firewall-cmd", "--reload")
			return nil
		}
	}
	if _, err := m.exec().LookPath("nft"); err == nil {
		if err := m.applyAutoAllowNFT(ctx, sshPorts, clientNets); err != nil {
			m.log().Warn(fmt.Sprintf("FIREWALL_MODE=auto: fgpn ensure failed (%v); falling back to iptables.", err))
		} else {
			return nil
		}
	}
	if _, err := m.exec().LookPath("iptables"); err == nil {
		m.applyAutoAllowIPTables(ctx, sshPorts, clientNets)
		return nil
	}
	return fmt.Errorf("no known firewall found")
}

// clientNetsFrom splits a space-separated client-network list
// (Config.ClientNet), falling back to the configured default.
func (m *Manager) clientNetsFrom(clientNets string) []string {
	if fields := strings.Fields(clientNets); len(fields) > 0 {
		return fields
	}
	return m.clientNets()
}

// applyAutoAllowNFT is the nftables branch of the auto-mode replay:
// the fgpn model (loopback + client allow + public drop, via fw)
// plus the public SSH/8111 accepts the old replay script inserted.
// Every insert is idempotent: a port that already has an accept
// rule is skipped, judged from the live chain listing.
func (m *Manager) applyAutoAllowNFT(ctx context.Context, sshPorts, clientNets string) error {
	cfg := m.cfg()
	firstNet := cfg.ClientNet
	if fields := strings.Fields(clientNets); len(fields) > 0 {
		firstNet = fields[0]
	}
	if _, err := fw.EnsureIngressRestrictionsWithRunner(ctx, executorRunner{m.exec()}, firstNet, []int{80, 443, 853}, []int{443}); err != nil {
		return err
	}
	ports := append(strings.Split(sshPorts, ","), "8111")
	listing, err := m.exec().Run(ctx, "nft", "list", "chain", "inet", "fgpn", "input")
	if err != nil {
		return err
	}
	for _, p := range ports {
		p = strings.TrimSpace(p)
		if p == "" || nftHasPublicAccept(listing, p) {
			continue
		}
		if _, err := m.exec().Run(ctx, "nft", "insert", "rule", "inet", "fgpn", "input",
			"tcp", "dport", p, "accept", "comment", `"5gpn-auto"`); err != nil {
			return err
		}
	}
	return nil
}

// nftHasPublicAccept reports whether listing (an `nft list chain`
// dump) already accepts TCP dport p for any source.
func nftHasPublicAccept(listing, port string) bool {
	for _, line := range strings.Split(listing, "\n") {
		if strings.Contains(line, "tcp dport "+port) && strings.Contains(line, "accept") {
			return true
		}
		// Set-form accepts cover the port too: `tcp dport { 22, 8111 }`.
		if strings.Contains(line, "tcp dport {") && strings.Contains(line, port) && strings.Contains(line, "accept") {
			return true
		}
	}
	return false
}

// applyAutoAllowIPTables is the iptables branch of the auto-mode
// replay: `iptables -C` then `-I` per rule, exactly as the retired
// script did. Every step is best-effort (`|| true` in the shell):
// a host whose iptables backend rejects a rule still keeps the
// rules that did apply.
func (m *Manager) applyAutoAllowIPTables(ctx context.Context, sshPorts, clientNets string) {
	ipt := func(checkArgs, insertArgs []string) {
		if _, err := m.exec().Run(ctx, "iptables", checkArgs...); err == nil {
			return
		}
		_, _ = m.exec().Run(ctx, "iptables", insertArgs...)
	}
	ports := append(strings.Split(sshPorts, ","), "8111")
	for _, p := range ports {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		ipt(
			[]string{"-C", "INPUT", "-p", "tcp", "--dport", p, "-m", "comment", "--comment", "5gpn-auto", "-j", "ACCEPT"},
			[]string{"-I", "INPUT", "-p", "tcp", "--dport", p, "-m", "comment", "--comment", "5gpn-auto", "-j", "ACCEPT"},
		)
	}
	for _, net := range m.clientNetsFrom(clientNets) {
		ipt(
			[]string{"-C", "INPUT", "-s", net, "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "comment", "--comment", "5gpn-auto", "-j", "ACCEPT"},
			[]string{"-I", "INPUT", "-s", net, "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "comment", "--comment", "5gpn-auto", "-j", "ACCEPT"},
		)
		ipt(
			[]string{"-C", "INPUT", "-s", net, "-p", "udp", "--dport", "443", "-m", "comment", "--comment", "5gpn-auto", "-j", "ACCEPT"},
			[]string{"-I", "INPUT", "-s", net, "-p", "udp", "--dport", "443", "-m", "comment", "--comment", "5gpn-auto", "-j", "ACCEPT"},
		)
	}
}

// executorRunner adapts a host Executor to the fw Runner interface
// (fw invokes `nft` with the args it is given).
type executorRunner struct{ exec Executor }

func (r executorRunner) Run(ctx context.Context, args ...string) (string, error) {
	return r.exec.Run(ctx, "nft", args...)
}

// firewalldRichRules renders the three rich rules auto mode adds per
// client network (TCP 80, TCP 443, UDP 443).
func firewalldRichRules(net string) []string {
	return []string{
		fmt.Sprintf(`rule family="ipv4" source address="%s" port port="80" protocol="tcp" accept`, net),
		fmt.Sprintf(`rule family="ipv4" source address="%s" port port="443" protocol="tcp" accept`, net),
		fmt.Sprintf(`rule family="ipv4" source address="%s" port port="443" protocol="udp" accept`, net),
	}
}

// AutoAllowUnitContent renders the oneshot unit replaying the
// auto-mode rules at boot, ordered after the host firewall
// services. It execs the Go binary directly (U3): `5gpn-go
// fw-allow <ssh-ports> <client-nets>` replays the same Go logic
// AutoAllow applied at install time. No script file is involved.
func AutoAllowUnitContent(goBinary, sshPorts, clientNets string) string {
	return fmt.Sprintf(`[Unit]
Description=5GPN-X auto-mode firewall allow rules
After=network-pre.target nftables.service netfilter-persistent.service iptables.service firewalld.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=%s fw-allow %s %s

[Install]
WantedBy=multi-user.target
`, goBinary, sshPorts, clientNets)
}

// WriteAutoAllowPersistence writes the boot-time replay unit (and
// removes a stale replay script left by an older install), then
// daemon-reloads and enables the unit (both best-effort, as in the
// shell's `|| true`). No script file is written any more (U3).
func (m *Manager) WriteAutoAllowPersistence(ctx context.Context, sshPorts, clientNets string) error {
	cfg := m.cfg()
	// A stale replay script from an older install must not survive:
	// the unit no longer execs it, and leaving an executable .sh
	// around would keep a shell path into the firewall.
	_ = m.fs().Remove(cfg.AutoAllowScript)
	if err := m.fs().MkdirAll(dirOf(cfg.AutoAllowUnit), 0o755); err != nil {
		return err
	}
	if err := m.fs().WriteFile(cfg.AutoAllowUnit,
		[]byte(AutoAllowUnitContent(cfg.GoBinary, sshPorts, clientNets)), 0o644); err != nil {
		return err
	}
	_, _ = m.exec().Run(ctx, "systemctl", "daemon-reload")
	_, _ = m.exec().Run(ctx, "systemctl", "enable", "5gpn-firewall-allow.service")
	return nil
}

// ManagedNFTConfig renders the nftables ruleset firewall_managed_apply
// generates: flush the ruleset, drop-by-default INPUT (loopback,
// established, SSH + 8111, rate-limited DoT 853, publicly reachable
// gateway ports 80/443 TCP + 443 UDP, ICMP), permissive
// forward/output, and include the pgw_exit table. The gateway ports
// are public, not client-net-scoped: the phone reaches the gateway
// from a public IP, and admission is enforced at the application
// layer (DoT rate limit + policy gating, SNI-only gateway dial).
// tcpPorts is the comma-space-joined SSH + 8111 list (e.g. "22, 8111") —
// the SSH ports are in the accept set before anything else is applied,
// so managed mode can never lock the operator out of SSH.
func ManagedNFTConfig(tcpPorts, exitNFTFile string) string {
	return fmt.Sprintf(`#!/usr/sbin/nft -f
flush ruleset

table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;
        iif "lo" accept
        ct state established,related accept
        tcp dport { %s } accept
        # DoT 853 — per-IP QPS 10000 then accept.
        tcp dport 853 meter dns_rate_dot { ip saddr limit rate over 10000/second } drop
        tcp dport 853 accept
        tcp dport { 80, 443 } accept
        udp dport 443 accept
        # ICMP for basic network health
        ip protocol icmp accept
        ip6 nexthdr icmpv6 accept
    }
    chain forward {
        type filter hook forward priority 0; policy accept;
    }
    chain output {
        type filter hook output priority 0; policy accept;
    }
}

# Egress-marking table (pgw_exit) lives in its own include so it can also be
# reloaded independently after partial firewall reloads.
include "%s"
`, tcpPorts, exitNFTFile)
}

// ManagedApply mirrors firewall_managed_apply: fully own the INPUT
// firewall. With nftables it backs up the pre-project ruleset once,
// generates the ruleset (SSH ports first), validates it, installs it and
// enables nftables; without nft it applies the equivalent iptables
// ruleset. Either way it records the managed marker.
func (m *Manager) ManagedApply(ctx context.Context, sshPorts string) error {
	tcpPortsIPT := sshPorts + ",8111"
	tcpPorts := strings.ReplaceAll(tcpPortsIPT, ",", ", ")
	if _, err := m.exec().LookPath("nft"); err == nil {
		return m.managedApplyNFT(ctx, tcpPorts)
	}
	return m.managedApplyIPTables(ctx, tcpPortsIPT)
}

// managedApplyNFT is the nftables branch of firewall_managed_apply.
func (m *Manager) managedApplyNFT(ctx context.Context, tcpPorts string) error {
	cfg := m.cfg()
	if data, err := m.fs().ReadFile(cfg.NFTConf); err == nil {
		if _, err := m.fs().Stat(cfg.NFTConf + ".pgw-backup"); err != nil {
			if !strings.Contains(string(data), "pgw_exit") {
				perm := os.FileMode(0o644)
				if info, err := m.fs().Stat(cfg.NFTConf); err == nil {
					perm = info.Mode().Perm()
				}
				if err := m.fs().WriteFile(cfg.NFTConf+".pgw-backup", data, perm); err != nil {
					return err
				}
				m.log().Info(fmt.Sprintf("Existing %s backed up to %s.pgw-backup", cfg.NFTConf, cfg.NFTConf))
			}
		}
	}
	tmp, err := m.fs().TempFile(dirOf(cfg.NFTConf), "nftables.conf.pgw.*")
	if err != nil {
		return err
	}
	if err := m.fs().WriteFile(tmp,
		[]byte(ManagedNFTConfig(tcpPorts, cfg.ExitNFTFile)), 0o600); err != nil {
		_ = m.fs().Remove(tmp)
		return err
	}
	if _, err := m.exec().Run(ctx, "nft", "-c", "-f", tmp); err != nil {
		_ = m.fs().Remove(tmp)
		m.log().Warn("Generated nftables config failed validation; existing firewall left unchanged.")
		return err
	}
	data, err := m.fs().ReadFile(tmp)
	if err != nil {
		_ = m.fs().Remove(tmp)
		return err
	}
	if err := m.fs().WriteFile(cfg.NFTConf, data, 0o755); err != nil {
		_ = m.fs().Remove(tmp)
		return err
	}
	_ = m.fs().Remove(tmp)
	if _, err := m.exec().Run(ctx, "nft", "-f", cfg.NFTConf); err != nil {
		m.log().Warn("Failed to load generated nftables configuration; firewall state may still be unchanged.")
		return err
	}
	if _, err := m.exec().Run(ctx, "systemctl", "enable", "nftables"); err != nil {
		m.log().Warn("Failed to enable nftables service.")
		return err
	}
	return m.writeFirewallMark()
}

// managedApplyIPTables is the iptables branch of firewall_managed_apply.
// Each iptables command must succeed (the shell's `|| return 1`); the
// ruleset is persisted with iptables-save afterwards.
func (m *Manager) managedApplyIPTables(ctx context.Context, tcpPortsIPT string) error {
	cfg := m.cfg()
	if _, err := m.fs().Stat(cfg.IPTRules + ".pgw-backup"); err != nil {
		if _, err := m.exec().LookPath("iptables-save"); err == nil {
			out, err := m.exec().Run(ctx, "iptables-save")
			if err != nil {
				return err
			}
			if err := m.fs().WriteFile(cfg.IPTRules+".pgw-backup", []byte(out), 0o644); err != nil {
				return err
			}
			m.log().Info(fmt.Sprintf("Existing iptables ruleset backed up to %s.pgw-backup", cfg.IPTRules))
		}
	}
	ipt := func(args ...string) error {
		_, err := m.exec().Run(ctx, "iptables", args...)
		return err
	}
	steps := [][]string{
		{"-F", "INPUT"},
		{"-P", "INPUT", "DROP"},
		{"-A", "INPUT", "-i", "lo", "-j", "ACCEPT"},
		{"-A", "INPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
		{"-A", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", tcpPortsIPT, "-j", "ACCEPT"},
		// DoT 853 — per-IP QPS 10000 then accept.
		{"-A", "INPUT", "-p", "tcp", "--dport", "853", "-m", "hashlimit", "--hashlimit-above", "10000/sec", "--hashlimit-burst", "10000", "--hashlimit-mode", "srcip", "--hashlimit-name", "dns_dot", "-j", "DROP"},
		{"-A", "INPUT", "-p", "tcp", "--dport", "853", "-j", "ACCEPT"},
		{"-A", "INPUT", "-s", "172.22.0.0/16", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", "ACCEPT"},
		{"-A", "INPUT", "-s", "172.22.0.0/16", "-p", "udp", "--dport", "443", "-j", "ACCEPT"},
		{"-A", "INPUT", "-p", "icmp", "-j", "ACCEPT"},
		{"-P", "FORWARD", "ACCEPT"},
		{"-P", "OUTPUT", "ACCEPT"},
	}
	for _, args := range steps {
		if err := ipt(args...); err != nil {
			return err
		}
	}
	if _, err := m.exec().LookPath("iptables-save"); err == nil {
		out, err := m.exec().Run(ctx, "iptables-save")
		if err != nil {
			m.log().Warn("Failed to persist iptables rules.")
			return err
		}
		if err := m.fs().WriteFile(cfg.IPTRules, []byte(out), 0o644); err != nil {
			m.log().Warn("Failed to persist iptables rules.")
			return err
		}
	}
	return m.writeFirewallMark()
}

// writeFirewallMark records that this host has project-managed firewall
// state so uninstall can clean up safely. The marker never opts a later
// install into managed mode.
func (m *Manager) writeFirewallMark() error {
	cfg := m.cfg()
	if err := m.fs().MkdirAll(dirOf(cfg.FirewallMarkFile), 0o755); err != nil {
		return err
	}
	return m.fs().WriteFile(cfg.FirewallMarkFile, []byte{}, 0o644)
}

// nftConfMentionsPGWExit mirrors the cleanup guard: the nftables config
// references the pgw_exit table or its include.
func nftConfMentionsPGWExit(content, exitNFTFile string) bool {
	return strings.Contains(content, "pgw_exit") || strings.Contains(content, exitNFTFile)
}

// pgwExitIncludePattern matches the include line cleanup strips.
func pgwExitIncludePattern(exitNFTFile string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^.*include[[:space:]]+"` + regexp.QuoteMeta(exitNFTFile) + `".*\n?`)
}

// stripPGWExitInclude removes the pgw-exit include line(s) from an
// nftables config, mirroring `grep -vE 'include\s+"/etc/5gpn/pgw-exit\.nft"'`.
func stripPGWExitInclude(content, exitNFTFile string) string {
	return pgwExitIncludePattern(exitNFTFile).ReplaceAllString(content, "")
}

// CleanupOnUninstall mirrors firewall_cleanup_on_uninstall in
// lib/host-setup.sh (called by do_uninstall before /etc/5gpn is removed).
// Managed mode writes /etc/nftables.conf with an include of the pgw-exit
// file; once that directory is gone the include dangles and
// nftables.service would fail to load on the next boot, leaving the host
// with NO firewall on a public IP. So the pre-install backup is restored,
// or the include is stripped (validating first, falling back to a minimal
// empty ruleset). The iptables ruleset gets the analogous treatment, and
// the auto-mode persistence artifacts, the managed marker and the
// pgw_exit table itself are dropped.
func (m *Manager) CleanupOnUninstall(ctx context.Context) error {
	cfg := m.cfg()

	if data, err := m.fs().ReadFile(cfg.NFTConf); err == nil && nftConfMentionsPGWExit(string(data), cfg.ExitNFTFile) {
		if backup, err := m.fs().ReadFile(cfg.NFTConf + ".pgw-backup"); err == nil {
			if err := m.fs().WriteFile(cfg.NFTConf, backup, 0o755); err != nil {
				return err
			}
			_ = m.fs().Remove(cfg.NFTConf + ".pgw-backup")
			m.log().Info(fmt.Sprintf("Restored pre-install %s from backup.", cfg.NFTConf))
		} else {
			tmp, err := m.fs().TempFile(dirOf(cfg.NFTConf), "nftables.conf.pgw.*")
			if err != nil {
				return err
			}
			filtered := stripPGWExitInclude(string(data), cfg.ExitNFTFile)
			if err := m.fs().WriteFile(tmp, []byte(filtered), 0o600); err != nil {
				_ = m.fs().Remove(tmp)
				return err
			}
			if _, err := m.exec().LookPath("nft"); err == nil {
				if _, err := m.exec().Run(ctx, "nft", "-c", "-f", tmp); err != nil {
					m.log().Warn(fmt.Sprintf("Could not derive a valid %s after dropping the pgw-exit include; writing a minimal empty ruleset instead.", cfg.NFTConf))
					if err := m.fs().WriteFile(tmp, []byte("#!/usr/sbin/nft -f\nflush ruleset\n"), 0o600); err != nil {
						_ = m.fs().Remove(tmp)
						return err
					}
				}
			}
			content, err := m.fs().ReadFile(tmp)
			if err != nil {
				_ = m.fs().Remove(tmp)
				return err
			}
			if err := m.fs().WriteFile(cfg.NFTConf, content, 0o755); err != nil {
				_ = m.fs().Remove(tmp)
				return err
			}
			_ = m.fs().Remove(tmp)
			m.log().Info(fmt.Sprintf("Removed dangling pgw-exit include from %s.", cfg.NFTConf))
		}
		if _, err := m.exec().LookPath("nft"); err == nil {
			_, _ = m.exec().Run(ctx, "nft", "-f", cfg.NFTConf)
		}
	}

	if backup, err := m.fs().ReadFile(cfg.IPTRules + ".pgw-backup"); err == nil {
		if err := m.fs().WriteFile(cfg.IPTRules, backup, 0o644); err != nil {
			return err
		}
		_ = m.fs().Remove(cfg.IPTRules + ".pgw-backup")
		m.log().Info(fmt.Sprintf("Restored pre-install %s from backup.", cfg.IPTRules))
		if _, err := m.exec().LookPath("iptables-restore"); err == nil {
			_, _ = m.exec().RunStdin(ctx, "iptables-restore", bytes.NewReader(backup))
		}
	}

	// Drop the auto-mode persistence artifacts and the managed marker.
	if _, err := m.fs().Stat(cfg.AutoAllowUnit); err == nil {
		_, _ = m.exec().Run(ctx, "systemctl", "disable", "--now", "5gpn-firewall-allow.service")
	}
	_ = m.fs().Remove(cfg.AutoAllowScript)
	_ = m.fs().Remove(cfg.AutoAllowUnit)
	_, _ = m.exec().Run(ctx, "systemctl", "daemon-reload")
	_ = m.fs().Remove(cfg.FirewallMarkFile)
	_, _ = m.exec().Run(ctx, "nft", "delete", "table", "inet", "pgw_exit")
	return nil
}
