package host

import (
	"context"
	"fmt"
	"strings"
)

// privateNetworks are the destinations the egress mark skips, verbatim from
// write_pgw_exit_nft / apply_pgw_exit_rules: loopback, RFC1918, link-local
// and CGNAT ranges, so proxy replies to the client network still take the
// normal route instead of the tunnel.
var privateNetworks = []string{
	"127.0.0.0/8",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	"100.64.0.0/10",
}

// ExitNFTContent renders write_pgw_exit_nft's file verbatim: the pgw_exit
// table marks the egress user's outbound traffic (mark 0x1) so policy
// routing can send it into a WireGuard tunnel, and clamps MSS on tunnel
// interfaces. Traffic to private/loopback ranges and DNS port 53 is not
// marked. exitUser/exitMark default to "pxout"/"0x1".
func ExitNFTContent(exitUser, exitMark string) string {
	return fmt.Sprintf(`#!/usr/sbin/nft -f
# Switchable egress: mark proxy ("%s") outbound so policy routing can send it
# into a WireGuard tunnel; clamp MSS on tunnel interfaces. Self-contained so it
# can be (re)loaded after any firewall reload without duplicating rules.
# Traffic to the client network and any private/loopback range is NOT marked,
# so proxy replies to 172.22.0.0/16 still take the normal route (not the tunnel).
table inet pgw_exit
delete table inet pgw_exit
table inet pgw_exit {
    chain mark_out {
        type route hook output priority -150; policy accept;
        ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 } return
        meta l4proto { tcp, udp } th dport 53 return
        meta skuid "%s" meta mark set %s
    }
    chain clamp {
        type filter hook postrouting priority mangle; policy accept;
        oifname "pgw-*" tcp flags syn tcp option maxseg size set rt mtu
    }
}
`, exitUser, exitUser, exitMark)
}

// WriteExitNFT mirrors write_pgw_exit_nft: write the egress-marking
// ruleset file (0644), creating its directory.
func (m *Manager) WriteExitNFT() error {
	cfg := m.cfg()
	if err := m.fs().MkdirAll(dirOf(cfg.ExitNFTFile), 0o755); err != nil {
		return err
	}
	return m.fs().WriteFile(cfg.ExitNFTFile,
		[]byte(ExitNFTContent(cfg.ExitUser, cfg.ExitMark)), 0o644)
}

// ApplyExitRules mirrors apply_pgw_exit_rules in lib/host-setup.sh. With
// nftables present it writes the pgw_exit file and loads it (`nft -f`).
// Otherwise, when iptables is present and the egress user exists, it
// installs the equivalent mangle-table OUTPUT rules (private-network
// and DNS returns first, then the MARK) plus the TCPMSS clamp on pgw+
// interfaces. With neither tool available it does nothing.
//
// L31: an `nft -f` failure is logged as a warning instead of being
// silently swallowed — the old code (mirroring the shell's
// `|| true`) reported success while the egress-marking rules were
// not loaded, so traffic left unmarked and the failure surfaced
// far away as "no network". The error is logged, not returned:
// SetupFirewall must keep degrading gracefully when nft is broken
// (auto mode falls back to preserve hints; see
// TestSetupFirewallAutoNoFirewall), so a failed load must be
// visible in the log, not a silent success and not a hard abort.
func (m *Manager) ApplyExitRules(ctx context.Context) error {
	cfg := m.cfg()
	if _, err := m.exec().LookPath("nft"); err == nil {
		if err := m.WriteExitNFT(); err != nil {
			return err
		}
		if _, err := m.exec().Run(ctx, "nft", "-f", cfg.ExitNFTFile); err != nil {
			m.log().Warn(fmt.Sprintf("nft -f %s failed: %v (egress-marking rules not loaded; traffic will leave unmarked)", cfg.ExitNFTFile, err))
		}
		return nil
	}
	if _, err := m.exec().LookPath("iptables"); err == nil {
		if _, err := m.exec().Run(ctx, "id", "-u", cfg.ExitUser); err == nil {
			m.applyExitRulesIPTables(ctx)
		}
	}
	return nil
}

// applyExitRulesIPTables is the iptables branch of apply_pgw_exit_rules.
// Every command is best-effort (`|| true` in the shell), so it never
// returns an error.
func (m *Manager) applyExitRulesIPTables(ctx context.Context) {
	cfg := m.cfg()
	ipt := func(args ...string) error {
		_, err := m.exec().Run(ctx, "iptables", args...)
		return err
	}
	// Delete any stale MARK rule, then the per-network RETURN rules.
	for ipt("-t", "mangle", "-D", "OUTPUT", "-m", "owner", "--uid-owner", cfg.ExitUser,
		"-j", "MARK", "--set-mark", cfg.ExitMark) == nil {
	}
	for _, net := range privateNetworks {
		for ipt("-t", "mangle", "-D", "OUTPUT", "-m", "owner", "--uid-owner", cfg.ExitUser,
			"-d", net, "-j", "RETURN") == nil {
		}
		_ = ipt("-t", "mangle", "-A", "OUTPUT", "-m", "owner", "--uid-owner", cfg.ExitUser,
			"-d", net, "-j", "RETURN")
	}
	for _, proto := range []string{"udp", "tcp"} {
		for ipt("-t", "mangle", "-D", "OUTPUT", "-m", "owner", "--uid-owner", cfg.ExitUser,
			"-p", proto, "--dport", "53", "-j", "RETURN") == nil {
		}
		_ = ipt("-t", "mangle", "-A", "OUTPUT", "-m", "owner", "--uid-owner", cfg.ExitUser,
			"-p", proto, "--dport", "53", "-j", "RETURN")
	}
	_ = ipt("-t", "mangle", "-A", "OUTPUT", "-m", "owner", "--uid-owner", cfg.ExitUser,
		"-j", "MARK", "--set-mark", cfg.ExitMark)
	// TCPMSS clamp on tunnel interfaces, added only when not already there.
	if err := ipt("-t", "mangle", "-C", "POSTROUTING", "-o", "pgw+", "-p", "tcp",
		"--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"); err != nil {
		_ = ipt("-t", "mangle", "-A", "POSTROUTING", "-o", "pgw+", "-p", "tcp",
			"--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu")
	}
}

// clientNets splits the configured client network list (space-separated in
// the shell's client_nets variable; a single 172.22.0.0/16 by default).
func (m *Manager) clientNets() []string {
	return strings.Fields(m.cfg().ClientNet)
}
