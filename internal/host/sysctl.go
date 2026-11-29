package host

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// TuningProfile is a sysctl tuning profile from resolve_tuning_profile.
type TuningProfile string

// Tuning profiles. essential is the default; performance is the legacy
// aggressive profile, opt-in via PGW_TUNING.
const (
	TuningEssential   TuningProfile = "essential"
	TuningPerformance TuningProfile = "performance"
)

// legacyProfilePattern mirrors the upgrade-path grep in
// resolve_tuning_profile: a sysctl file whose header names the old
// standard, low-memory or performance profile keeps the aggressive tuning.
var legacyProfilePattern = regexp.MustCompile(`profile: (standard|low-memory|performance)`)

// ResolveTuningProfile mirrors resolve_tuning_profile in lib/host-setup.sh.
// env is the raw PGW_TUNING value; existingContent is the current sysctl
// file's content ("" when the file is missing). The second return value
// reports whether an unknown PGW_TUNING was warned about.
func ResolveTuningProfile(env, existingContent string) (TuningProfile, bool) {
	switch env {
	case string(TuningEssential):
		return TuningEssential, false
	case string(TuningPerformance):
		return TuningPerformance, false
	case "":
		// Fall through to the upgrade-path check below.
	default:
		return TuningEssential, true
	}
	// Upgrade path: hosts that already run the old aggressive profile keep
	// it, so an update does not silently change kernel behaviour.
	if legacyProfilePattern.MatchString(existingContent) {
		return TuningPerformance, false
	}
	return TuningEssential, false
}

// resolveTuningProfile reads the current sysctl file (if any) and resolves
// the profile, warning on an unknown PGW_TUNING value.
func (m *Manager) resolveTuningProfile() TuningProfile {
	var content string
	if data, err := m.fs().ReadFile(m.cfg().SysctlFile); err == nil {
		content = string(data)
	}
	profile, warned := ResolveTuningProfile(m.cfg().Tuning, content)
	if warned {
		m.log().Warn(fmt.Sprintf("Unknown PGW_TUNING='%s'; using essential", m.cfg().Tuning))
	}
	return profile
}

// EssentialSysctlContent renders write_essential_sysctl's file. bbrAvailable
// mirrors `grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control`:
// when BBR is available the fq qdisc and bbr congestion control are
// appended after the base settings.
func EssentialSysctlContent(bbrAvailable bool) string {
	var b strings.Builder
	b.WriteString(`# Proxy Gateway Optimizations (profile: essential)
# Only settings the gateway needs to function. Re-run the installer with
# PGW_TUNING=performance for the aggressive throughput profile.
net.ipv4.ip_forward=1
net.ipv4.conf.all.rp_filter=2
net.ipv4.conf.default.rp_filter=2
`)
	if bbrAvailable {
		b.WriteString(`net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
`)
	}
	return b.String()
}

// performanceValues are the LOWMEM-scaled numbers from
// write_performance_sysctl.
type performanceValues struct {
	fileMax       int
	nrOpen        int
	netdevBacklog int
	somaxconn     int
	conntrackMax  int
	tcpSynBacklog int
	tcpOrphans    int
	bufMax        int
	swappiness    int
}

func performanceValuesFor(lowMem bool) performanceValues {
	if lowMem {
		return performanceValues{
			fileMax: 1048576, nrOpen: 1048576, netdevBacklog: 16384,
			somaxconn: 4096, conntrackMax: 131072,
			tcpSynBacklog: 8192, tcpOrphans: 8192,
			bufMax: 16777216, swappiness: 60,
		}
	}
	return performanceValues{
		fileMax: 10240000, nrOpen: 2097152, netdevBacklog: 65536,
		somaxconn: 10240000, conntrackMax: 10240000,
		tcpSynBacklog: 65536, tcpOrphans: 10240,
		bufMax: 134217728, swappiness: 0,
	}
}

// PerformanceSysctlContent renders write_performance_sysctl's file.
// memPages is the host's memory in 4 KiB pages (from /proc/meminfo); the
// net.ipv4.tcp_mem line is appended only when it is positive, exactly as
// the shell appends it only when mem_pages is non-empty and > 0.
func PerformanceSysctlContent(lowMem bool, memPages int64) string {
	v := performanceValuesFor(lowMem)
	header := "performance"
	if lowMem {
		header = "performance, low-memory scaled"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Proxy Gateway Optimizations (profile: %s)\n", header)
	fmt.Fprintf(&b, "fs.file-max=%d\n", v.fileMax)
	fmt.Fprintf(&b, "fs.nr_open=%d\n", v.nrOpen)
	b.WriteString(`net.core.default_qdisc=fq
`)
	fmt.Fprintf(&b, "net.core.netdev_max_backlog=%d\n", v.netdevBacklog)
	fmt.Fprintf(&b, "net.core.somaxconn=%d\n", v.somaxconn)
	b.WriteString(`net.ipv4.conf.all.rp_filter=2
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
`)
	fmt.Fprintf(&b, "net.ipv4.tcp_max_orphans=%d\n", v.tcpOrphans)
	fmt.Fprintf(&b, "net.ipv4.tcp_max_syn_backlog=%d\n", v.tcpSynBacklog)
	b.WriteString(`net.ipv4.tcp_mtu_probing=1
net.ipv4.tcp_no_metrics_save=1
net.ipv4.tcp_retries1=2
net.ipv4.tcp_retries2=2
net.ipv4.tcp_rfc1337=1
`)
	fmt.Fprintf(&b, "net.ipv4.tcp_rmem=8192 65536 %d\n", v.bufMax)
	b.WriteString(`net.ipv4.tcp_moderate_rcvbuf=1
net.ipv4.tcp_sack=1
net.ipv4.tcp_syn_retries=2
net.ipv4.tcp_synack_retries=2
net.ipv4.tcp_syncookies=1
net.ipv4.tcp_timestamps=1
net.ipv4.tcp_tw_reuse=1
net.ipv4.tcp_window_scaling=1
`)
	fmt.Fprintf(&b, "net.ipv4.tcp_wmem=8192 131072 %d\n", v.bufMax)
	b.WriteString(`net.netfilter.nf_conntrack_generic_timeout=10
net.netfilter.nf_conntrack_icmp_timeout=2
`)
	fmt.Fprintf(&b, "net.netfilter.nf_conntrack_max=%d\n", v.conntrackMax)
	b.WriteString(`net.netfilter.nf_conntrack_tcp_max_retrans=2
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
`)
	fmt.Fprintf(&b, "vm.swappiness=%d\n", v.swappiness)
	if memPages > 0 {
		fmt.Fprintf(&b, "net.ipv4.tcp_mem=%d %d %d\n",
			memPages*12/100, memPages*50/100, memPages*70/100)
	}
	return b.String()
}

// bbrAvailable mirrors `grep -qw bbr` over the congestion-control list.
func bbrAvailable(content string) bool {
	for _, w := range strings.Fields(content) {
		if w == "bbr" {
			return true
		}
	}
	return false
}

// memPagesFromMeminfo mirrors the shell's mem_pages computation:
// `awk '/MemTotal/ { printf "%d", ($2 * 1024) / 4096 }' /proc/meminfo`
// ($2 is KiB, so pages = KiB / 4). It returns 0 when MemTotal is missing
// or unparseable.
func memPagesFromMeminfo(data []byte) int64 {
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "MemTotal:" {
			kb, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil || kb <= 0 {
				return 0
			}
			return kb / 4
		}
	}
	return 0
}

// swappinessPattern mirrors the sed in write_performance_sysctl that
// comments out a vm.swappiness line in /etc/sysctl.conf.
var swappinessPattern = regexp.MustCompile(`(?m)^([[:space:]]*vm\.swappiness[[:space:]]*=)`)

// commentSwappiness comments out vm.swappiness assignments in sysctl.conf
// content, prefixing them exactly as the shell's sed does.
func commentSwappiness(content string) string {
	return swappinessPattern.ReplaceAllString(content,
		"# disabled by 5gpn (see 99-5gpn.conf): $1")
}

// limitsBlock is the block system_tuning appends to limits.conf when it
// does not already mention 5gpn-limits.
const limitsBlock = `# 5gpn-limits
* soft nofile 1048576
* hard nofile 1048576
root soft nofile 1048576
root hard nofile 1048576
`

// thpEnabledPath / thpDefragPath are the sysfs knobs the
// disable-THP unit writes.
const (
	thpEnabledPath = "/sys/kernel/mm/transparent_hugepage/enabled"
	thpDefragPath  = "/sys/kernel/mm/transparent_hugepage/defrag"
)

// DisableTHPPaths writes "never" to the two transparent-hugepage
// sysfs knobs, best-effort: a knob that is not writable (no THP in
// the kernel, read-only sysfs) is skipped, exactly as the retired
// unit's `test -w ... && echo never > ... || true` did. It never
// returns an error for an unwritable knob.
func DisableTHPPaths(enabledPath, defragPath string) {
	for _, p := range []string{enabledPath, defragPath} {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0)
		if err != nil {
			continue
		}
		_, _ = f.WriteString("never")
		_ = f.Close()
	}
}

// DisableTransparentHugePages disables THP through the production
// sysfs paths (the `5gpn-go disable-thp` subcommand).
func DisableTransparentHugePages() {
	DisableTHPPaths(thpEnabledPath, thpDefragPath)
}

// thpUnitContent is the disable-transparent-huge-pages unit
// system_tuning writes. It execs the Go binary directly (U4) —
// no /bin/sh -c, no shell at all: `5gpn-go disable-thp` writes
// "never" to both sysfs knobs, best-effort.
func thpUnitContent(goBinary string) string {
	return `[Unit]
Description=Disable Transparent Huge Pages (THP)
DefaultDependencies=no
After=sysinit.target local-fs.target

[Service]
Type=oneshot
ExecStart=` + goBinary + ` disable-thp

[Install]
WantedBy=basic.target
`
}

// journaldContent is the journald drop-in system_tuning writes, verbatim.
const journaldContent = `[Journal]
SystemMaxUse=384M
SystemMaxFileSize=128M
ForwardToSyslog=no
`

// ApplyTuning mirrors system_tuning in lib/host-setup.sh: resolve the
// profile, write the sysctl file, apply it with `sysctl --system`
// (restoring the previous file on failure), then append the nofile limits,
// install the disable-THP unit and the journald drop-in, and reload /
// restart the affected systemd units.
func (m *Manager) ApplyTuning(ctx context.Context) error {
	cfg := m.cfg()
	profile := m.resolveTuningProfile()
	m.log().Info(fmt.Sprintf("Applying kernel and system tuning (profile: %s)...", profile))

	var backup []byte
	backupExists := false
	if data, err := m.fs().ReadFile(cfg.SysctlFile); err == nil {
		backup = data
		backupExists = true
	}

	if profile == TuningPerformance {
		if err := m.writePerformanceSysctl(ctx); err != nil {
			return err
		}
	} else {
		if err := m.writeEssentialSysctl(ctx); err != nil {
			return err
		}
	}

	if _, err := m.exec().Run(ctx, "sysctl", "--system"); err != nil {
		if backupExists {
			_ = m.fs().WriteFile(cfg.SysctlFile, backup, 0o644)
			_, _ = m.exec().Run(ctx, "sysctl", "--system")
		} else {
			_ = m.fs().Remove(cfg.SysctlFile)
		}
		m.log().Error("sysctl apply failed; previous tuning restored")
		return fmt.Errorf("sysctl --system failed: %w", err)
	}

	if data, err := m.fs().ReadFile(cfg.LimitsFile); err != nil || !strings.Contains(string(data), "5gpn-limits") {
		if err := m.fs().AppendFile(cfg.LimitsFile, []byte(limitsBlock), 0o644); err != nil {
			return err
		}
	}

	if err := m.fs().MkdirAll(dirOf(cfg.THPUnitFile), 0o755); err != nil {
		return err
	}
	if err := m.fs().WriteFile(cfg.THPUnitFile, []byte(thpUnitContent(cfg.GoBinary)), 0o644); err != nil {
		return err
	}
	if err := m.fs().MkdirAll(dirOf(cfg.JournaldFile), 0o755); err != nil {
		return err
	}
	if err := m.fs().WriteFile(cfg.JournaldFile, []byte(journaldContent), 0o644); err != nil {
		return err
	}
	// The shell runs this daemon-reload bare (under set -e it aborts the
	// install on failure); the two calls below carry `|| true`.
	if _, err := m.exec().Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %w", err)
	}
	_, _ = m.exec().Run(ctx, "systemctl", "enable", "--now", "disable-transparent-huge-pages.service")
	_, _ = m.exec().Run(ctx, "systemctl", "restart", "systemd-journald")
	m.log().OK("System tuning applied")
	return nil
}

// writeEssentialSysctl mirrors write_essential_sysctl: modprobe tcp_bbr
// (failures ignored), then write the essential file, appending the BBR
// lines when the kernel reports bbr as available.
func (m *Manager) writeEssentialSysctl(ctx context.Context) error {
	cfg := m.cfg()
	_, _ = m.exec().Run(ctx, "modprobe", "tcp_bbr")
	bbr := false
	if data, err := m.fs().ReadFile(cfg.BBRControlFile); err == nil {
		bbr = bbrAvailable(string(data))
	}
	return m.fs().WriteFile(cfg.SysctlFile, []byte(EssentialSysctlContent(bbr)), 0o644)
}

// writePerformanceSysctl mirrors write_performance_sysctl: modprobe
// nf_conntrack (failures ignored), install the modules-load entry, write
// the performance file (tcp_mem from /proc/meminfo), and comment out any
// vm.swappiness line in /etc/sysctl.conf.
func (m *Manager) writePerformanceSysctl(ctx context.Context) error {
	cfg := m.cfg()
	_, _ = m.exec().Run(ctx, "modprobe", "nf_conntrack")
	if err := m.fs().MkdirAll(dirOf(cfg.ModulesLoadFile), 0o755); err != nil {
		return err
	}
	if err := m.fs().WriteFile(cfg.ModulesLoadFile, []byte("nf_conntrack\n"), 0o644); err != nil {
		return err
	}
	var memPages int64
	if data, err := m.fs().ReadFile(cfg.MemInfoFile); err == nil {
		memPages = memPagesFromMeminfo(data)
	}
	if err := m.fs().WriteFile(cfg.SysctlFile,
		[]byte(PerformanceSysctlContent(cfg.LowMem, memPages)), 0o644); err != nil {
		return err
	}
	if data, err := m.fs().ReadFile(cfg.SysctlConf); err == nil {
		if swappinessPattern.Match(data) {
			if err := m.fs().WriteFile(cfg.SysctlConf, []byte(commentSwappiness(string(data))), 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

// migrateHeaderPattern mirrors the header guard in
// migrate_push_conntrack_timeout: only files written by the project with
// the legacy standard/low-memory/performance profile are migrated.
var migrateHeaderPattern = regexp.MustCompile(`(?m)^# Proxy Gateway Optimizations \(profile: (standard|low-memory|performance)`)

// establishedValuePattern extracts the established-timeout value, mirroring
// the shell's sed that only matches a bare numeric value on the line.
var establishedValuePattern = regexp.MustCompile(`(?m)^net\.netfilter\.nf_conntrack_tcp_timeout_established=([0-9][0-9]*)$`)

// established30Pattern matches the exact line the migration rewrites.
var established30Pattern = regexp.MustCompile(`(?m)^net\.netfilter\.nf_conntrack_tcp_timeout_established=30$`)

// MigratePushConntrackTimeout mirrors migrate_push_conntrack_timeout in
// lib/host-setup.sh (run on upgrade): when the sysctl file still carries
// the legacy 30s established conntrack timeout and the live kernel value
// is also the old project default (30s), rewrite the file to 86400s and
// set the live value, recording the old runtime value for rollback.
// Custom file values and custom live values are left alone. It is a no-op
// (nil error) when the file is missing, a symlink, an essential-profile
// run, or the values are not the legacy defaults.
func (m *Manager) MigratePushConntrackTimeout(ctx context.Context) error {
	cfg := m.cfg()
	info, err := m.fs().Lstat(cfg.SysctlFile)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	// Note the shell tests the raw PGW_TUNING value here, not the resolved
	// profile: an unset PGW_TUNING still migrates.
	if cfg.Tuning == string(TuningEssential) {
		return nil
	}
	data, err := m.fs().ReadFile(cfg.SysctlFile)
	if err != nil {
		return nil
	}
	if !migrateHeaderPattern.Match(data) {
		return nil
	}
	// The shell's sed prints every matching line, so a file with the key
	// twice yields a multi-line $current that matches neither 30 nor
	// 86400 and aborts the migration; require exactly one match here.
	matches := establishedValuePattern.FindAllSubmatch(data, -1)
	if len(matches) != 1 {
		return nil
	}
	current := string(matches[0][1])
	if current != "30" && current != "86400" {
		return nil
	}
	runtime, err := m.sysctlValue(ctx, ConntrackEstablishedKey)
	if err != nil {
		return err
	}
	if runtime != "30" {
		return nil
	}
	if current == "30" {
		tmp, err := m.fs().TempFile(dirOf(cfg.SysctlFile), "99-5gpn.conf.*")
		if err != nil {
			return err
		}
		updated := established30Pattern.ReplaceAllString(string(data),
			"net.netfilter.nf_conntrack_tcp_timeout_established=86400")
		if err := m.fs().WriteFile(tmp, []byte(updated), 0o644); err != nil {
			_ = m.fs().Remove(tmp)
			return err
		}
		if err := m.fs().Rename(tmp, cfg.SysctlFile); err != nil {
			_ = m.fs().Remove(tmp)
			return err
		}
	}
	// Record the old runtime value before changing the live kernel value,
	// exactly as the shell sets push_sysctl_restore=1 before sysctl -w.
	m.pushSysctlOldRuntime = runtime
	m.pushSysctlRestore = true
	if err := m.setSysctlValue(ctx, ConntrackEstablishedKey, "86400"); err != nil {
		return err
	}
	if got, err := m.sysctlValue(ctx, ConntrackEstablishedKey); err != nil || got != "86400" {
		if err == nil {
			err = fmt.Errorf("sysctl %s is %q, want 86400", ConntrackEstablishedKey, got)
		}
		return err
	}
	return nil
}

// RollbackPushConntrackTimeout mirrors rollback_push_conntrack_timeout:
// restore the live conntrack timeout recorded by
// MigratePushConntrackTimeout. It is a no-op when no migration ran.
func (m *Manager) RollbackPushConntrackTimeout(ctx context.Context) error {
	if !m.pushSysctlRestore {
		return nil
	}
	if err := m.setSysctlValue(ctx, ConntrackEstablishedKey, m.pushSysctlOldRuntime); err != nil {
		return err
	}
	got, err := m.sysctlValue(ctx, ConntrackEstablishedKey)
	if err != nil {
		return err
	}
	if got != m.pushSysctlOldRuntime {
		return fmt.Errorf("sysctl %s is %q, want %q",
			ConntrackEstablishedKey, got, m.pushSysctlOldRuntime)
	}
	return nil
}

// sysctlValue mirrors `sysctl -n <key>`.
func (m *Manager) sysctlValue(ctx context.Context, key string) (string, error) {
	out, err := m.exec().Run(ctx, "sysctl", "-n", key)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

// setSysctlValue mirrors `sysctl -w <key>=<value>`.
func (m *Manager) setSysctlValue(ctx context.Context, key, value string) error {
	_, err := m.exec().Run(ctx, "sysctl", "-w", key+"="+value)
	return err
}
