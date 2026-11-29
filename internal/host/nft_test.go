package host

import (
	"context"
	"strings"
	"testing"
)

const wantExitNFT = `#!/usr/sbin/nft -f
# Switchable egress: mark proxy ("pxout") outbound so policy routing can send it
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
        meta skuid "pxout" meta mark set 0x1
    }
    chain clamp {
        type filter hook postrouting priority mangle; policy accept;
        oifname "pgw-*" tcp flags syn tcp option maxseg size set rt mtu
    }
}
`

func TestExitNFTContent(t *testing.T) {
	if got := ExitNFTContent("pxout", "0x1"); got != wantExitNFT {
		t.Errorf("ExitNFTContent differs:\n--- got ---\n%s\n--- want ---\n%s", got, wantExitNFT)
	}
}

func TestApplyExitRulesNFT(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, _ := testManager(t)
	if err := m.ApplyExitRules(ctx); err != nil {
		t.Fatalf("ApplyExitRules: %v", err)
	}
	if got := fs.read(t, "/etc/5gpn/pgw-exit.nft"); got != wantExitNFT {
		t.Errorf("pgw-exit.nft differs:\n--- got ---\n%s\n--- want ---\n%s", got, wantExitNFT)
	}
	if !exec.called("nft", "-f", "/etc/5gpn/pgw-exit.nft") {
		t.Errorf("nft -f not called; calls: %v", exec.argvList())
	}
}

func TestApplyExitRulesIPTables(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, _ := testManager(t)
	delete(exec.lookPaths, "nft")
	// iptables -D/-C fail (rule absent), so the delete loops terminate at
	// once and the TCPMSS -A must run.
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "iptables" {
			for _, a := range args {
				if a == "-D" || a == "-C" {
					return "", errFakeExit1
				}
			}
		}
		return "", nil
	}
	if err := m.ApplyExitRules(ctx); err != nil {
		t.Fatalf("ApplyExitRules: %v", err)
	}
	if fs.exists("/etc/5gpn/pgw-exit.nft") {
		t.Error("iptables branch must not write the nft file")
	}
	calls := exec.argvList()
	mustContain := []string{
		`iptables -t mangle -A OUTPUT -m owner --uid-owner pxout -d 127.0.0.0/8 -j RETURN`,
		`iptables -t mangle -A OUTPUT -m owner --uid-owner pxout -d 100.64.0.0/10 -j RETURN`,
		`iptables -t mangle -A OUTPUT -m owner --uid-owner pxout -p udp --dport 53 -j RETURN`,
		`iptables -t mangle -A OUTPUT -m owner --uid-owner pxout -p tcp --dport 53 -j RETURN`,
		`iptables -t mangle -A OUTPUT -m owner --uid-owner pxout -j MARK --set-mark 0x1`,
		`iptables -t mangle -A POSTROUTING -o pgw+ -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu`,
	}
	for _, want := range mustContain {
		found := false
		for _, got := range calls {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing iptables call %q; calls: %v", want, calls)
		}
	}
	// The MARK add must come after the RETURN adds.
	markIdx, retIdx := -1, -1
	for i, c := range calls {
		if strings.Contains(c, "-j MARK --set-mark") {
			markIdx = i
		}
		if strings.Contains(c, "-d 10.0.0.0/8 -j RETURN") && strings.Contains(c, "-A OUTPUT") {
			retIdx = i
		}
	}
	if markIdx < 0 || retIdx < 0 || markIdx < retIdx {
		t.Errorf("MARK (idx %d) must come after RETURN adds (idx %d)", markIdx, retIdx)
	}
}

func TestApplyExitRulesIPTablesNoUser(t *testing.T) {
	ctx := context.Background()
	m, exec, _, _ := testManager(t)
	delete(exec.lookPaths, "nft")
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "id" {
			return "", errFakeExit1
		}
		return "", nil
	}
	if err := m.ApplyExitRules(ctx); err != nil {
		t.Fatalf("ApplyExitRules: %v", err)
	}
	for _, c := range exec.argvList() {
		if strings.HasPrefix(c, "iptables") {
			t.Errorf("iptables must not run when the egress user is missing; calls: %v", exec.argvList())
			break
		}
	}
}

func TestApplyExitRulesNoTool(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, _ := testManager(t)
	delete(exec.lookPaths, "nft")
	delete(exec.lookPaths, "iptables")
	if err := m.ApplyExitRules(ctx); err != nil {
		t.Fatalf("ApplyExitRules: %v", err)
	}
	if fs.exists("/etc/5gpn/pgw-exit.nft") {
		t.Error("no firewall tool: nothing should be written")
	}
}

// A failing `nft -f` must be visible, not silently swallowed:
// ApplyExitRules still returns nil (SetupFirewall degrades
// gracefully when nft is broken), but it logs a warning naming
// the file and the failure, so the missing egress-marking rules
// do not surface far away as "no network".
func TestApplyExitRulesNFTFailureIsLogged(t *testing.T) {
	ctx := context.Background()
	m, exec, _, log := testManager(t)
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "nft" {
			return "", errFakeExit1
		}
		return "", nil
	}
	if err := m.ApplyExitRules(ctx); err != nil {
		t.Fatalf("ApplyExitRules with a broken nft should still return nil (graceful degradation): %v", err)
	}
	if !log.has("nft -f /etc/5gpn/pgw-exit.nft failed") {
		t.Errorf("missing nft failure warning; logs: %v", log.all())
	}
}
