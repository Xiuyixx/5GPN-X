package cert

import (
	"context"
	"errors"
	"strings"
)

// OpenCertHTTPPort mirrors open_cert_http_port in lib/host-setup.sh:
// temporarily open TCP/80 for the Let's Encrypt HTTP-01 challenge
// with nftables, falling back to iptables. The tagged rule is what
// CloseCertHTTPPort removes. The Gateway answers the challenge on
// :80; this only opens the firewall so the public validator can
// reach it.
func (m *Manager) OpenCertHTTPPort(ctx context.Context) error {
	m.log().Info("Temporarily opening TCP/80 for Let's Encrypt HTTP-01...")
	if _, err := m.exec().LookPath("nft"); err == nil {
		if _, err := m.exec().Run(ctx, "nft", "list", "table", "inet", "filter"); err == nil {
			if _, err := m.exec().Run(ctx, "nft", "insert", "rule", "inet", "filter", "input",
				"tcp", "dport", "80", "accept", "comment", `"5gpn-cert-http"`); err != nil {
				m.log().Warn("Failed to temporarily open TCP/80 with nftables.")
				return err
			}
			return nil
		}
	}
	if _, err := m.exec().LookPath("iptables"); err == nil {
		if _, err := m.exec().Run(ctx, "iptables", "-I", "INPUT", "1", "-p", "tcp",
			"--dport", "80", "-m", "comment", "--comment", "5gpn-cert-http", "-j", "ACCEPT"); err != nil {
			m.log().Warn("Failed to temporarily open TCP/80 with iptables.")
			return err
		}
		return nil
	}
	m.log().Warn("Cannot temporarily open TCP/80: neither nft nor iptables is available.")
	return errors.New("cannot temporarily open TCP/80: neither nft nor iptables is available")
}

// CloseCertHTTPPort mirrors close_cert_http_port in lib/host-setup.sh
// (called by restore_reverse_proxy_firewall in cert.sh): delete only the
// tagged temporary TCP/80 rules; never reload a full ruleset here, because
// in preserve mode /etc/nftables.conf belongs to the user.
func (m *Manager) CloseCertHTTPPort(ctx context.Context) {
	if _, err := m.exec().LookPath("nft"); err == nil {
		if _, err := m.exec().Run(ctx, "nft", "list", "table", "inet", "filter"); err == nil {
			for {
				out, err := m.exec().Run(ctx, "nft", "--handle", "list", "chain", "inet", "filter", "input")
				if err != nil {
					break
				}
				handle := parseCertHTTPHandle(out)
				if handle == "" {
					break
				}
				if _, err := m.exec().Run(ctx, "nft", "delete", "rule", "inet", "filter", "input", "handle", handle); err != nil {
					break
				}
			}
		}
	}
	if _, err := m.exec().LookPath("iptables"); err == nil {
		for {
			if _, err := m.exec().Run(ctx, "iptables", "-D", "INPUT", "-p", "tcp",
				"--dport", "80", "-m", "comment", "--comment", "5gpn-cert-http", "-j", "ACCEPT"); err != nil {
				break
			}
		}
	}
}

// parseCertHTTPHandle mirrors the awk in the shell originals:
// `awk '/5gpn-cert-http/ { print $NF; exit }'` over the --handle chain
// listing: the handle of the first line mentioning the tagged rule.
func parseCertHTTPHandle(listing string) string {
	for _, line := range strings.Split(listing, "\n") {
		if !strings.Contains(line, "5gpn-cert-http") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		return fields[len(fields)-1]
	}
	return ""
}
