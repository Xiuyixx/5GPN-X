package host

import (
	"strings"
	"testing"
)

func TestResolveTuningProfile(t *testing.T) {
	cases := []struct {
		env     string
		content string
		want    TuningProfile
		warned  bool
	}{
		{"essential", "", TuningEssential, false},
		{"performance", "", TuningPerformance, false},
		{"", "", TuningEssential, false},
		{"", "# Proxy Gateway Optimizations (profile: performance)\n", TuningPerformance, false},
		{"", "# Proxy Gateway Optimizations (profile: standard)\n", TuningPerformance, false},
		{"", "# Proxy Gateway Optimizations (profile: low-memory)\n", TuningPerformance, false},
		{"", "# Proxy Gateway Optimizations (profile: essential)\n", TuningEssential, false},
		{"bogus", "", TuningEssential, true},
		{"PERFORMANCE", "", TuningEssential, true},
	}
	for _, c := range cases {
		got, warned := ResolveTuningProfile(c.env, c.content)
		if got != c.want || warned != c.warned {
			t.Errorf("ResolveTuningProfile(%q, %q) = (%q, %v), want (%q, %v)",
				c.env, c.content, got, warned, c.want, c.warned)
		}
	}
}

func TestResolveFirewallMode(t *testing.T) {
	cases := []struct {
		env    string
		want   FirewallMode
		warned bool
	}{
		{"preserve", FirewallPreserve, false},
		{"auto", FirewallAuto, false},
		{"managed", FirewallManaged, false},
		{"", FirewallPreserve, false},
		{"bogus", FirewallPreserve, true},
		{"MANAGED", FirewallPreserve, true},
	}
	for _, c := range cases {
		got, warned := ResolveFirewallMode(c.env)
		if got != c.want || warned != c.warned {
			t.Errorf("ResolveFirewallMode(%q) = (%q, %v), want (%q, %v)",
				c.env, got, warned, c.want, c.warned)
		}
	}
}

const wantEssentialSysctl = `# Proxy Gateway Optimizations (profile: essential)
# Only settings the gateway needs to function. Re-run the installer with
# PGW_TUNING=performance for the aggressive throughput profile.
net.ipv4.ip_forward=1
net.ipv4.conf.all.rp_filter=2
net.ipv4.conf.default.rp_filter=2
`

const wantEssentialSysctlBBR = wantEssentialSysctl + `net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
`

func TestEssentialSysctlContent(t *testing.T) {
	if got := EssentialSysctlContent(false); got != wantEssentialSysctl {
		t.Errorf("EssentialSysctlContent(false) differs:\n--- got ---\n%s\n--- want ---\n%s", got, wantEssentialSysctl)
	}
	if got := EssentialSysctlContent(true); got != wantEssentialSysctlBBR {
		t.Errorf("EssentialSysctlContent(true) differs:\n--- got ---\n%s\n--- want ---\n%s", got, wantEssentialSysctlBBR)
	}
}

func TestPerformanceSysctlContentNormal(t *testing.T) {
	// MemTotal 1048576 KiB -> 262144 pages -> tcp_mem 31457 131072 183500.
	want := `# Proxy Gateway Optimizations (profile: performance)
fs.file-max=10240000
fs.nr_open=2097152
net.core.default_qdisc=fq
net.core.netdev_max_backlog=65536
net.core.somaxconn=10240000
net.ipv4.conf.all.rp_filter=2
net.ipv4.conf.default.rp_filter=2
net.ipv4.ip_default_ttl=128
net.ipv4.ip_forward=1
net.ipv4.ip_local_port_range=10240 65535
net.ipv4.tcp_congestion_control=bbr
net.ipv4.tcp_dsack=1
net.ipv4.tcp_ecn=1
net.ipv4.tcp_fastopen=1027
net.ipv4.tcp_fastopen_blackhole_timeout_sec=0
net.ipv4.tcp_fin_timeout=2
net.ipv4.tcp_keepalive_intvl=5
net.ipv4.tcp_keepalive_probes=2
net.ipv4.tcp_keepalive_time=120
net.ipv4.tcp_max_orphans=10240
net.ipv4.tcp_max_syn_backlog=65536
net.ipv4.tcp_mtu_probing=1
net.ipv4.tcp_no_metrics_save=1
net.ipv4.tcp_retries1=2
net.ipv4.tcp_retries2=2
net.ipv4.tcp_rfc1337=1
net.ipv4.tcp_rmem=8192 65536 134217728
net.ipv4.tcp_moderate_rcvbuf=1
net.ipv4.tcp_sack=1
net.ipv4.tcp_syn_retries=2
net.ipv4.tcp_synack_retries=2
net.ipv4.tcp_syncookies=1
net.ipv4.tcp_timestamps=1
net.ipv4.tcp_tw_reuse=1
net.ipv4.tcp_window_scaling=1
net.ipv4.tcp_wmem=8192 131072 134217728
net.netfilter.nf_conntrack_generic_timeout=10
net.netfilter.nf_conntrack_icmp_timeout=2
net.netfilter.nf_conntrack_max=10240000
net.netfilter.nf_conntrack_tcp_max_retrans=2
net.netfilter.nf_conntrack_tcp_timeout_close=2
net.netfilter.nf_conntrack_tcp_timeout_close_wait=2
# Keep idle TLS sessions (including iOS/APNs push connections) tracked long
# enough to survive normal idle periods. A 30s conntrack timeout is shorter
# than common push heartbeats, regardless of whether SO_KEEPALIVE is enabled.
net.netfilter.nf_conntrack_tcp_timeout_established=86400
net.netfilter.nf_conntrack_tcp_timeout_fin_wait=2
net.netfilter.nf_conntrack_tcp_timeout_last_ack=2
net.netfilter.nf_conntrack_tcp_timeout_max_retrans=2
net.netfilter.nf_conntrack_tcp_timeout_syn_recv=2
net.netfilter.nf_conntrack_tcp_timeout_syn_sent=2
net.netfilter.nf_conntrack_tcp_timeout_time_wait=2
net.netfilter.nf_conntrack_tcp_timeout_unacknowledged=2
net.netfilter.nf_conntrack_udp_timeout=2
net.netfilter.nf_conntrack_udp_timeout_stream=30
vm.swappiness=0
net.ipv4.tcp_mem=31457 131072 183500
`
	if got := PerformanceSysctlContent(false, 262144); got != want {
		t.Errorf("PerformanceSysctlContent(false, 262144) differs:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestPerformanceSysctlContentLowMem(t *testing.T) {
	got := PerformanceSysctlContent(true, 0)
	for _, line := range []string{
		"# Proxy Gateway Optimizations (profile: performance, low-memory scaled)",
		"fs.file-max=1048576",
		"fs.nr_open=1048576",
		"net.core.netdev_max_backlog=16384",
		"net.core.somaxconn=4096",
		"net.netfilter.nf_conntrack_max=131072",
		"net.ipv4.tcp_max_syn_backlog=8192",
		"net.ipv4.tcp_max_orphans=8192",
		"net.ipv4.tcp_rmem=8192 65536 16777216",
		"net.ipv4.tcp_wmem=8192 131072 16777216",
		"vm.swappiness=60",
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("low-memory content missing %q", line)
		}
	}
	// No memory info -> no tcp_mem line.
	if strings.Contains(got, "tcp_mem=") {
		t.Errorf("low-memory content with 0 pages should not contain tcp_mem, got:\n%s", got)
	}
}

func TestMemPagesFromMeminfo(t *testing.T) {
	if got := memPagesFromMeminfo([]byte("MemTotal:       1048576 kB\nMemFree: 1 kB\n")); got != 262144 {
		t.Errorf("memPages = %d, want 262144", got)
	}
	if got := memPagesFromMeminfo([]byte("MemFree: 1 kB\n")); got != 0 {
		t.Errorf("memPages without MemTotal = %d, want 0", got)
	}
	if got := memPagesFromMeminfo([]byte("MemTotal: abc kB\n")); got != 0 {
		t.Errorf("memPages with bad MemTotal = %d, want 0", got)
	}
}

func TestBBRAvailable(t *testing.T) {
	if !bbrAvailable("reno cubic bbr\n") {
		t.Error("bbrAvailable should be true when bbr is listed")
	}
	if bbrAvailable("reno cubic\n") {
		t.Error("bbrAvailable should be false when bbr is not listed")
	}
	if bbrAvailable("bbrx cubic\n") {
		t.Error("bbrAvailable must match the whole word bbr, not a prefix")
	}
}

func TestCommentSwappiness(t *testing.T) {
	in := "net.ipv4.ip_forward=1\nvm.swappiness=60\n  vm.swappiness = 10\n# vm.swappiness=5\n"
	want := "net.ipv4.ip_forward=1\n# disabled by 5gpn (see 99-5gpn.conf): vm.swappiness=60\n# disabled by 5gpn (see 99-5gpn.conf):   vm.swappiness = 10\n# vm.swappiness=5\n"
	if got := commentSwappiness(in); got != want {
		t.Errorf("commentSwappiness differs:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestParseSSHPorts(t *testing.T) {
	cases := []struct {
		name string
		conn string
		sshd string
		ss   string
		want string
	}{
		{
			"empty falls back to 22",
			"", "", "", "22",
		},
		{
			"union sorted deduped",
			"203.0.113.1 40000 192.0.2.1 2222",
			"port 2222\nport 22\n",
			"LISTEN 0 4096 0.0.0.0:2200 0.0.0.0:* users:(\"sshd\",pid=1,fd=3)\n",
			"22,2200,2222",
		},
		{
			"sshd config only",
			"", "port 2022\n", "", "2022",
		},
		{
			"ss lines without sshd ignored",
			"", "", "LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* users:(\"nginx\",pid=1,fd=3)\n", "22",
		},
		{
			"ipv6 listener address",
			"", "", "LISTEN 0 4096 [::]:2222 [::]:* users:(\"sshd\",pid=1,fd=3)\n", "2222",
		},
		{
			"non-numeric values ignored",
			"a b c notaport", "port abc\n", "LISTEN 0 4096 0.0.0.0:xx 0.0.0.0:* users:(\"sshd\",pid=1,fd=3)\n", "22",
		},
	}
	for _, c := range cases {
		if got := FormatSSHPorts(ParseSSHPorts(c.conn, c.sshd, c.ss)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestNewFromEnv(t *testing.T) {
	t.Setenv("PGW_TUNING", "performance")
	t.Setenv("FIREWALL_MODE", "managed")
	t.Setenv("LOWMEM", "yes")
	t.Setenv("PGW_SYSCTL_FILE", "/tmp/custom.conf")
	t.Setenv("PGW_EXIT_NFT", "/tmp/pgw-exit.nft")
	m := NewFromEnv()
	if m.Config.Tuning != "performance" || m.Config.FirewallMode != "managed" || !m.Config.LowMem {
		t.Errorf("NewFromEnv config = %+v, want tuning=performance mode=managed lowmem=true", m.Config)
	}
	if m.Config.SysctlFile != "/tmp/custom.conf" || m.Config.ExitNFTFile != "/tmp/pgw-exit.nft" {
		t.Errorf("NewFromEnv paths = %q %q", m.Config.SysctlFile, m.Config.ExitNFTFile)
	}
}
