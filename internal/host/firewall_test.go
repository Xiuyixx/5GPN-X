package host

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const wantManagedNFT = `#!/usr/sbin/nft -f
flush ruleset

table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;
        iif "lo" accept
        ct state established,related accept
        tcp dport { 22, 8111 } accept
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
include "/etc/5gpn/pgw-exit.nft"
`

func TestManagedNFTConfig(t *testing.T) {
	if got := ManagedNFTConfig("22, 8111", "/etc/5gpn/pgw-exit.nft"); got != wantManagedNFT {
		t.Errorf("ManagedNFTConfig differs:\n--- got ---\n%s\n--- want ---\n%s", got, wantManagedNFT)
	}
	// Multiple SSH ports join with ", ".
	if got := ManagedNFTConfig("22, 2200, 2222", "/etc/5gpn/pgw-exit.nft"); !strings.Contains(got, "tcp dport { 22, 2200, 2222 } accept") {
		t.Errorf("multi-port config missing SSH ports:\n%s", got)
	}
}

// U3: auto mode persists a unit that execs the Go binary — no
// replay script is generated, and the replay itself runs through
// direct nft/iptables invocations.
func TestAutoAllowUnitContent(t *testing.T) {
	wantUnit := `[Unit]
Description=5GPN-X auto-mode firewall allow rules
After=network-pre.target nftables.service netfilter-persistent.service iptables.service firewalld.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/5gpn/bin/5gpn-go fw-allow 22,2222 172.22.0.0/16

[Install]
WantedBy=multi-user.target
`
	if got := AutoAllowUnitContent("/opt/5gpn/bin/5gpn-go", "22,2222", "172.22.0.0/16"); got != wantUnit {
		t.Errorf("unit differs:\n--- got ---\n%s\n--- want ---\n%s", got, wantUnit)
	}
}

func TestApplyAutoAllowNFT(t *testing.T) {
	ctx := context.Background()
	m, exec, _, _ := testManager(t)
	exec.runFunc = func(name string, args ...string) (string, error) {
		// Empty chain listing: nothing is accepted yet, so every
		// public accept must be inserted.
		return "", nil
	}
	if err := m.ApplyAutoAllow(ctx, "22,2222", "172.22.0.0/16"); err != nil {
		t.Fatalf("ApplyAutoAllow: %v", err)
	}
	for _, p := range []string{"22", "2222", "8111"} {
		if !exec.called("nft", "insert", "rule", "inet", "fgpn", "input", "tcp", "dport", p, "accept", "comment", `"5gpn-auto"`) {
			t.Errorf("missing nft public accept for %s; calls: %v", p, exec.argvList())
		}
	}
	for _, c := range exec.argvList() {
		if strings.HasPrefix(c, "bash ") || c == "bash" {
			t.Errorf("replay must never invoke bash: %v", exec.argvList())
		}
	}
}

func TestApplyAutoAllowNFTSkipsExistingAccepts(t *testing.T) {
	ctx := context.Background()
	m, exec, _, _ := testManager(t)
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "nft" && len(args) >= 2 && args[0] == "list" {
			// 22 is already accepted; 8111 is not.
			return "tcp dport 22 accept comment \"5gpn-auto\"\n", nil
		}
		return "", nil
	}
	if err := m.ApplyAutoAllow(ctx, "22", "172.22.0.0/16"); err != nil {
		t.Fatalf("ApplyAutoAllow: %v", err)
	}
	if exec.called("nft", "insert", "rule", "inet", "fgpn", "input", "tcp", "dport", "22", "accept", "comment", `"5gpn-auto"`) {
		t.Error("already-accepted port 22 must not be inserted again")
	}
	if !exec.called("nft", "insert", "rule", "inet", "fgpn", "input", "tcp", "dport", "8111", "accept", "comment", `"5gpn-auto"`) {
		t.Errorf("missing nft public accept for 8111; calls: %v", exec.argvList())
	}
}

func TestApplyAutoAllowIPTables(t *testing.T) {
	ctx := context.Background()
	m, exec, _, _ := testManager(t)
	delete(exec.lookPaths, "nft")
	exec.runFunc = func(name string, args ...string) (string, error) {
		// iptables -C always fails (rule absent): every rule is inserted.
		if name == "iptables" && len(args) > 0 && args[0] == "-C" {
			return "", errFakeExit1
		}
		return "", nil
	}
	if err := m.ApplyAutoAllow(ctx, "22", "172.22.0.0/16"); err != nil {
		t.Fatalf("ApplyAutoAllow: %v", err)
	}
	for _, want := range []string{
		"iptables -I INPUT -p tcp --dport 22 -m comment --comment 5gpn-auto -j ACCEPT",
		"iptables -I INPUT -p tcp --dport 8111 -m comment --comment 5gpn-auto -j ACCEPT",
		"iptables -I INPUT -s 172.22.0.0/16 -p tcp -m multiport --dports 80,443 -m comment --comment 5gpn-auto -j ACCEPT",
		"iptables -I INPUT -s 172.22.0.0/16 -p udp --dport 443 -m comment --comment 5gpn-auto -j ACCEPT",
	} {
		found := false
		for _, got := range exec.argvList() {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("missing call %q; calls: %v", want, exec.argvList())
		}
	}
}

func TestApplyAutoAllowNoFirewall(t *testing.T) {
	ctx := context.Background()
	m, exec, _, _ := testManager(t)
	delete(exec.lookPaths, "ufw")
	delete(exec.lookPaths, "firewall-cmd")
	delete(exec.lookPaths, "nft")
	delete(exec.lookPaths, "iptables")
	if err := m.ApplyAutoAllow(ctx, "22", "172.22.0.0/16"); err == nil {
		t.Fatal("ApplyAutoAllow with no firewall must fail")
	}
}

// sshProbeRunFunc answers the SSH detection subprocesses.
func sshProbeRunFunc(t *testing.T) func(string, ...string) (string, error) {
	t.Helper()
	return func(name string, args ...string) (string, error) {
		switch name {
		case "sshd":
			return "port 2222\nport 22\n", nil
		case "ss":
			return "LISTEN 0 4096 0.0.0.0:2200 0.0.0.0:* users:(\"sshd\",pid=1,fd=3)\n", nil
		default:
			return "", nil
		}
	}
}

func TestDetectSSHPorts(t *testing.T) {
	ctx := context.Background()
	m, exec, _, _ := testManager(t)
	m.LookupEnv = func(name string) (string, bool) {
		if name == "SSH_CONNECTION" {
			return "203.0.113.1 40000 192.0.2.1 2222", true
		}
		return "", false
	}
	exec.runFunc = sshProbeRunFunc(t)
	if got := m.DetectSSHPorts(ctx); got != "22,2200,2222" {
		t.Errorf("DetectSSHPorts = %q, want %q", got, "22,2200,2222")
	}
}

func TestSetupFirewallPreserve(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, log := testManager(t)
	exec.runFunc = sshProbeRunFunc(t)
	if err := m.SetupFirewall(ctx); err != nil {
		t.Fatalf("SetupFirewall: %v", err)
	}
	if got := fs.read(t, "/etc/5gpn/pgw-exit.nft"); got != wantExitNFT {
		t.Errorf("pgw-exit.nft differs:\n%s", got)
	}
	if !log.has("Firewall mode: preserve (detected SSH port(s): 22,2200,2222)") {
		t.Errorf("missing mode log; logs: %v", log.all())
	}
	if !log.has("FIREWALL_MODE=preserve: leaving the existing host firewall untouched.") {
		t.Errorf("missing preserve hint; logs: %v", log.all())
	}
	if !log.has("TCP 22,2200,2222 (SSH), 853 (DoT), 8111 (iOS profile)") {
		t.Errorf("missing ports hint; logs: %v", log.all())
	}
	if !log.has("Firewall configured (gateway ports 80/443/853 publicly reachable; admission enforced at the application layer)") {
		t.Errorf("missing ok log; logs: %v", log.all())
	}
}

func TestSetupFirewallAutoUFW(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, _ := testManager(t)
	m.Config.FirewallMode = "auto"
	exec.lookPaths["ufw"] = "/usr/sbin/ufw"
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "ufw" {
			return "Status: active\n", nil
		}
		return "", nil
	}
	if err := m.SetupFirewall(ctx); err != nil {
		t.Fatalf("SetupFirewall: %v", err)
	}
	for _, want := range []string{
		"ufw allow 22/tcp",
		"ufw allow 853/tcp",
		"ufw allow 8111/tcp",
		"ufw allow from 172.22.0.0/16 to any port 80,443 proto tcp",
		"ufw allow from 172.22.0.0/16 to any port 443 proto udp",
	} {
		if !exec.called("ufw", strings.Split(strings.TrimPrefix(want, "ufw "), " ")...) {
			t.Errorf("missing call %q; calls: %v", want, exec.argvList())
		}
	}
	// UFW mode does not persist the replay script.
	if fs.exists("/usr/local/bin/5gpn-fw-allow.sh") {
		t.Error("UFW mode must not write the auto-allow script")
	}
}

func TestSetupFirewallAutoNFT(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, log := testManager(t)
	m.Config.FirewallMode = "auto"
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "nft" {
			return "", nil // `nft list chain inet filter input` succeeds
		}
		return "", nil
	}
	if err := m.SetupFirewall(ctx); err != nil {
		t.Fatalf("SetupFirewall: %v", err)
	}
	// U3: no replay script is written any more; the unit execs
	// the Go binary with the detected ports and client net.
	if fs.exists("/usr/local/bin/5gpn-fw-allow.sh") {
		t.Error("auto mode must not write a replay script any more")
	}
	unit := fs.read(t, "/etc/systemd/system/5gpn-firewall-allow.service")
	if !strings.Contains(unit, "ExecStart=/opt/5gpn/bin/5gpn-go fw-allow 22 172.22.0.0/16") {
		t.Errorf("auto unit must exec the Go binary:\n%s", unit)
	}
	if strings.Contains(unit, ".sh") || strings.Contains(unit, "bash") {
		t.Errorf("auto unit must not reference a shell script:\n%s", unit)
	}
	// The rules were applied in-process (no bash replay): the
	// public SSH accept went through nft directly.
	if !exec.called("nft", "insert", "rule", "inet", "fgpn", "input", "tcp", "dport", "22", "accept", "comment", `"5gpn-auto"`) {
		t.Errorf("nft public accept for SSH missing; calls: %v", exec.argvList())
	}
	for _, c := range exec.argvList() {
		if c == "bash /usr/local/bin/5gpn-fw-allow.sh" {
			t.Errorf("replay script must not run; calls: %v", exec.argvList())
		}
	}
	if !exec.called("systemctl", "enable", "5gpn-firewall-allow.service") {
		t.Errorf("auto unit not enabled; calls: %v", exec.argvList())
	}
	if !log.has("ensuring fgpn ingress rules") {
		t.Errorf("missing auto log; logs: %v", log.all())
	}
}

func TestSetupFirewallAutoNoFirewall(t *testing.T) {
	ctx := context.Background()
	m, exec, _, log := testManager(t)
	m.Config.FirewallMode = "auto"
	delete(exec.lookPaths, "ufw")
	delete(exec.lookPaths, "firewall-cmd")
	delete(exec.lookPaths, "iptables")
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "nft" {
			return "", errFakeExit1 // nft is unusable here
		}
		return "", nil
	}
	if err := m.SetupFirewall(ctx); err != nil {
		t.Fatalf("SetupFirewall: %v", err)
	}
	if !log.has("fgpn ensure failed") {
		t.Errorf("missing nft fallback warning; logs: %v", log.all())
	}
	if !log.has("no known firewall found; nothing to change.") {
		t.Errorf("missing no-firewall warning; logs: %v", log.all())
	}
	if !log.has("FIREWALL_MODE=preserve: leaving the existing host firewall untouched.") {
		t.Errorf("preserve hints should follow; logs: %v", log.all())
	}
}

func TestSetupFirewallManagedNFT(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, log := testManager(t)
	m.Config.FirewallMode = "managed"
	if err := m.SetupFirewall(ctx); err != nil {
		t.Fatalf("SetupFirewall: %v", err)
	}
	if got := fs.read(t, "/etc/nftables.conf"); got != wantManagedNFT {
		t.Errorf("nftables.conf differs:\n--- got ---\n%s\n--- want ---\n%s", got, wantManagedNFT)
	}
	if !fs.exists("/etc/5gpn/.firewall-managed") {
		t.Error("managed marker not written")
	}
	if !exec.called("nft", "-f", "/etc/nftables.conf") {
		t.Errorf("nft -f not called; calls: %v", exec.argvList())
	}
	if !exec.called("systemctl", "enable", "nftables") {
		t.Errorf("nftables not enabled; calls: %v", exec.argvList())
	}
	if !log.has("Firewall mode: managed (detected SSH port(s): 22)") {
		t.Errorf("missing mode log; logs: %v", log.all())
	}
}

func TestSetupFirewallManagedNFTValidationFails(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, log := testManager(t)
	m.Config.FirewallMode = "managed"
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "nft" && len(args) > 0 && args[0] == "-c" {
			return "", errFakeExit1
		}
		return "", nil
	}
	if err := m.SetupFirewall(ctx); err == nil {
		t.Fatal("SetupFirewall should fail when nft validation fails")
	}
	if fs.exists("/etc/nftables.conf") {
		t.Error("invalid ruleset must not be installed")
	}
	if fs.exists("/etc/5gpn/.firewall-managed") {
		t.Error("marker must not be written on failure")
	}
	if !log.has("Managed firewall failed; inspect live rules") {
		t.Errorf("missing managed failure warning; logs: %v", log.all())
	}
}

func TestSetupFirewallManagedNFTBacksUpOnce(t *testing.T) {
	ctx := context.Background()
	m, _, fs, log := testManager(t)
	m.Config.FirewallMode = "managed"
	fs.put("/etc/nftables.conf", "# pre-project ruleset\n", 0o644)
	if err := m.SetupFirewall(ctx); err != nil {
		t.Fatalf("SetupFirewall: %v", err)
	}
	if got := fs.read(t, "/etc/nftables.conf.pgw-backup"); got != "# pre-project ruleset\n" {
		t.Errorf("backup = %q", got)
	}
	if !log.has("Existing /etc/nftables.conf backed up to /etc/nftables.conf.pgw-backup") {
		t.Errorf("missing backup log; logs: %v", log.all())
	}
	// A second managed run must not overwrite the first backup.
	fs.put("/etc/nftables.conf", wantManagedNFT, 0o755)
	if err := m.SetupFirewall(ctx); err != nil {
		t.Fatalf("second SetupFirewall: %v", err)
	}
	if got := fs.read(t, "/etc/nftables.conf.pgw-backup"); got != "# pre-project ruleset\n" {
		t.Errorf("backup overwritten on second run: %q", got)
	}
}

func TestSetupFirewallManagedIPTables(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, _ := testManager(t)
	m.Config.FirewallMode = "managed"
	delete(exec.lookPaths, "nft")
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "iptables-save" {
			return "# old rules\n", nil
		}
		// iptables -D/-C fail (rule absent): the egress delete loops in
		// ApplyExitRules terminate at once, as on a real host.
		if name == "iptables" {
			for _, a := range args {
				if a == "-D" || a == "-C" {
					return "", errFakeExit1
				}
			}
		}
		return "", nil
	}
	if err := m.SetupFirewall(ctx); err != nil {
		t.Fatalf("SetupFirewall: %v", err)
	}
	if got := fs.read(t, "/etc/iptables.rules.pgw-backup"); got != "# old rules\n" {
		t.Errorf("iptables backup = %q", got)
	}
	if got := fs.read(t, "/etc/iptables.rules"); got != "# old rules\n" {
		t.Errorf("iptables rules = %q", got)
	}
	for _, want := range []string{
		"iptables -F INPUT",
		"iptables -P INPUT DROP",
		"iptables -A INPUT -p tcp -m multiport --dports 22,8111 -j ACCEPT",
		"iptables -A INPUT -p tcp --dport 853 -m hashlimit --hashlimit-above 10000/sec --hashlimit-burst 10000 --hashlimit-mode srcip --hashlimit-name dns_dot -j DROP",
		"iptables -A INPUT -s 172.22.0.0/16 -p tcp -m multiport --dports 80,443 -j ACCEPT",
		"iptables -A INPUT -s 172.22.0.0/16 -p udp --dport 443 -j ACCEPT",
	} {
		found := false
		for _, got := range exec.argvList() {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("missing call %q; calls: %v", want, exec.argvList())
		}
	}
	if !fs.exists("/etc/5gpn/.firewall-managed") {
		t.Error("managed marker not written")
	}
}

func TestCleanupOnUninstallRestoresBackups(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, log := testManager(t)
	fs.put("/etc/nftables.conf", "table inet filter {}\ninclude \"/etc/5gpn/pgw-exit.nft\"\n", 0o755)
	fs.put("/etc/nftables.conf.pgw-backup", "# pre-install\n", 0o644)
	fs.put("/etc/iptables.rules", "# managed\n", 0o644)
	fs.put("/etc/iptables.rules.pgw-backup", "# old iptables\n", 0o644)
	fs.put("/usr/local/bin/5gpn-fw-allow.sh", "#!/bin/bash\n", 0o755)
	fs.put("/etc/systemd/system/5gpn-firewall-allow.service", "[Unit]\n", 0o644)
	fs.put("/etc/5gpn/.firewall-managed", "", 0o644)
	if err := m.CleanupOnUninstall(ctx); err != nil {
		t.Fatalf("CleanupOnUninstall: %v", err)
	}
	if got := fs.read(t, "/etc/nftables.conf"); got != "# pre-install\n" {
		t.Errorf("nftables.conf = %q, want pre-install backup", got)
	}
	if fs.exists("/etc/nftables.conf.pgw-backup") {
		t.Error("nft backup should be consumed")
	}
	if got := fs.read(t, "/etc/iptables.rules"); got != "# old iptables\n" {
		t.Errorf("iptables.rules = %q, want old backup", got)
	}
	if fs.exists("/etc/iptables.rules.pgw-backup") {
		t.Error("iptables backup should be consumed")
	}
	if fs.exists("/usr/local/bin/5gpn-fw-allow.sh") || fs.exists("/etc/systemd/system/5gpn-firewall-allow.service") {
		t.Error("auto-mode artifacts should be removed")
	}
	if fs.exists("/etc/5gpn/.firewall-managed") {
		t.Error("managed marker should be removed")
	}
	if !exec.called("systemctl", "disable", "--now", "5gpn-firewall-allow.service") {
		t.Errorf("auto unit not disabled; calls: %v", exec.argvList())
	}
	if !exec.called("systemctl", "daemon-reload") {
		t.Errorf("daemon-reload not called; calls: %v", exec.argvList())
	}
	if !exec.called("nft", "delete", "table", "inet", "pgw_exit") {
		t.Errorf("pgw_exit table not deleted; calls: %v", exec.argvList())
	}
	// iptables-restore received the restored ruleset on stdin.
	found := false
	for _, c := range exec.calls {
		if c.name == "iptables-restore" && c.stdin == "# old iptables\n" {
			found = true
		}
	}
	if !found {
		t.Errorf("iptables-restore with backup stdin not called; calls: %v", exec.argvList())
	}
	if !log.has("Restored pre-install /etc/nftables.conf from backup.") {
		t.Errorf("missing restore log; logs: %v", log.all())
	}
}

func TestCleanupOnUninstallStripsInclude(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, log := testManager(t)
	fs.put("/etc/nftables.conf", "table inet filter {\n}\ninclude \"/etc/5gpn/pgw-exit.nft\"\n", 0o755)
	if err := m.CleanupOnUninstall(ctx); err != nil {
		t.Fatalf("CleanupOnUninstall: %v", err)
	}
	if got := fs.read(t, "/etc/nftables.conf"); got != "table inet filter {\n}\n" {
		t.Errorf("include not stripped:\n%s", got)
	}
	if !log.has("Removed dangling pgw-exit include from /etc/nftables.conf.") {
		t.Errorf("missing strip log; logs: %v", log.all())
	}
	if !exec.called("nft", "-f", "/etc/nftables.conf") {
		t.Errorf("reloaded ruleset not applied; calls: %v", exec.argvList())
	}
}

func TestCleanupOnUninstallMinimalFallback(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, log := testManager(t)
	fs.put("/etc/nftables.conf", "table inet filter {}\ninclude \"/etc/5gpn/pgw-exit.nft\"\n", 0o755)
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "nft" && len(args) > 0 && args[0] == "-c" {
			return "", errFakeExit1
		}
		return "", nil
	}
	if err := m.CleanupOnUninstall(ctx); err != nil {
		t.Fatalf("CleanupOnUninstall: %v", err)
	}
	if got := fs.read(t, "/etc/nftables.conf"); got != "#!/usr/sbin/nft -f\nflush ruleset\n" {
		t.Errorf("minimal fallback not written:\n%s", got)
	}
	if !log.has("writing a minimal empty ruleset instead.") {
		t.Errorf("missing fallback warning; logs: %v", log.all())
	}
}

func TestCleanupOnUninstallNoManagedState(t *testing.T) {
	ctx := context.Background()
	m, exec, fs, _ := testManager(t)
	fs.put("/etc/nftables.conf", "# user ruleset, no pgw here\n", 0o644)
	if err := m.CleanupOnUninstall(ctx); err != nil {
		t.Fatalf("CleanupOnUninstall: %v", err)
	}
	if got := fs.read(t, "/etc/nftables.conf"); got != "# user ruleset, no pgw here\n" {
		t.Errorf("untouched ruleset changed:\n%s", got)
	}
	for _, c := range exec.argvList() {
		if c == "nft -f /etc/nftables.conf" {
			t.Errorf("nft -f must not run when nothing was cleaned; calls: %v", exec.argvList())
		}
	}
}

func TestCertHTTPDelegation(t *testing.T) {
	ctx := context.Background()
	m, _, _, _ := testManager(t)
	fake := &fakeCertHTTP{}
	m.CertHTTP = fake
	if err := m.OpenCertHTTPPort(ctx); err != nil {
		t.Fatalf("OpenCertHTTPPort: %v", err)
	}
	m.CloseCertHTTPPort(ctx)
	if fake.opens != 1 || fake.closes != 1 {
		t.Errorf("cert delegation opens=%d closes=%d, want 1/1", fake.opens, fake.closes)
	}
	fake.err = errors.New("no firewall")
	if err := m.OpenCertHTTPPort(ctx); err == nil {
		t.Error("OpenCertHTTPPort should propagate the delegate error")
	}
}

func TestRestoreReverseProxyFirewall(t *testing.T) {
	ctx := context.Background()
	m, _, _, _ := testManager(t)
	fake := &fakeCertHTTP{}
	m.CertHTTP = fake
	if err := m.RestoreReverseProxyFirewall(ctx); err != nil {
		t.Fatalf("RestoreReverseProxyFirewall: %v", err)
	}
	if fake.closes != 1 {
		t.Errorf("closes = %d, want 1", fake.closes)
	}
}

func TestPreserveHints(t *testing.T) {
	m, _, _, log := testManager(t)
	lines := m.PreserveHints("22,2222")
	if len(lines) != 6 {
		t.Fatalf("PreserveHints returned %d lines, want 6", len(lines))
	}
	if !strings.Contains(lines[2], "TCP 22,2222 (SSH), 853 (DoT), 8111 (iOS profile)") {
		t.Errorf("hint line wrong: %q", lines[2])
	}
	if len(log.infos) != 6 {
		t.Errorf("expected 6 info logs, got %d", len(log.infos))
	}
}
