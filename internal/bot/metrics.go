package bot

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// System metrics ported from tgbot.py system_metrics(): /proc sampling
// over 0.7s, loadavg, meminfo, disk, conntrack, traffic, uptime.

// FormatBytes is tgbot.py _fmt_bytes.
func FormatBytes(n float64) string {
	for _, unit := range []string{"B", "K", "M", "G", "T"} {
		if n < 1024 {
			if unit == "B" {
				return fmt.Sprintf("%d%s", int(n), unit)
			}
			return fmt.Sprintf("%.1f%s", n, unit)
		}
		n /= 1024
	}
	return fmt.Sprintf("%.1fP", n)
}

func readFileTrimmed(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func readIntFile(path string, def int64) int64 {
	n, err := strconv.ParseInt(readFileTrimmed(path), 10, 64)
	if err != nil {
		return def
	}
	return n
}

func cpuIdleTotal() (idle, total int64) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 5 {
		return 0, 0
	}
	var vals []int64
	for _, f := range fields[1:] {
		v, err := strconv.ParseInt(f, 10, 64)
		if err != nil {
			break
		}
		vals = append(vals, v)
	}
	if len(vals) < 4 {
		return 0, 0
	}
	idle = vals[3]
	if len(vals) > 4 {
		idle += vals[4] // iowait
	}
	for _, v := range vals {
		total += v
	}
	return idle, total
}

func defaultIface() string {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n")[1:] {
		p := strings.Fields(line)
		if len(p) < 4 || p[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseInt(p[3], 16, 64)
		if err == nil && flags&0x2 != 0 {
			return p[0]
		}
	}
	return ""
}

func ifaceBytes(iface string) (rx, tx int64) {
	if iface == "" {
		return 0, 0
	}
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, ":") {
			continue
		}
		name, rest, _ := strings.Cut(line, ":")
		if strings.TrimSpace(name) != iface {
			continue
		}
		f := strings.Fields(rest)
		if len(f) > 8 {
			rx, _ = strconv.ParseInt(f[0], 10, 64)
			tx, _ = strconv.ParseInt(f[8], 10, 64)
		}
	}
	return rx, tx
}

func establishedCount() int {
	n := 0
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) > 3 && fields[3] == "01" { // ESTABLISHED
				n++
			}
		}
	}
	return n
}

// procRoot is the /proc mount SystemMetrics samples. A package
// variable (not a parameter) so the production call stays
// SystemMetrics(): tests point it at a scratch dir to exercise the
// failure branch (D27).
var procRoot = "/proc"

// SystemMetrics renders the "🖥 服务器" block (tgbot.py system_metrics).
// Unlike the old code it reports failure instead of rendering a
// degraded block: when the core sample (/proc/stat) cannot be read
// it returns an error, and the caller (live.go Status, mirroring
// tgbot.py op_status) appends "（服务器指标获取失败：…）" instead.
// The remaining /proc reads still degrade individually (load "?", mem
// 0, conntrack "n/a"), as in the Python version's per-field guards.
func SystemMetrics() (string, error) {
	if _, err := os.ReadFile(filepath.Join(procRoot, "stat")); err != nil {
		return "", fmt.Errorf("read /proc/stat: %w", err)
	}
	idle0, tot0 := cpuIdleTotal()
	iface := defaultIface()
	rx0, tx0 := ifaceBytes(iface)
	time.Sleep(700 * time.Millisecond)
	idle1, tot1 := cpuIdleTotal()
	rx1, tx1 := ifaceBytes(iface)

	dtot := tot1 - tot0
	if dtot == 0 {
		dtot = 1
	}
	cpu := int(100 * (1 - float64(idle1-idle0)/float64(dtot)))
	if cpu < 0 {
		cpu = 0
	}
	if cpu > 100 {
		cpu = 100
	}
	rxRate := float64(0)
	txRate := float64(0)
	if rx1 > rx0 {
		rxRate = float64(rx1-rx0) / 0.7
	}
	if tx1 > tx0 {
		txRate = float64(tx1-tx0) / 0.7
	}

	load := "?"
	if parts := strings.Fields(readFileTrimmed("/proc/loadavg")); len(parts) >= 3 {
		load = strings.Join(parts[:3], " ")
	}
	cores := 1
	if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		cores = strings.Count(string(data), "processor\t:")
		if cores == 0 {
			cores = 1
		}
	}

	mi := map[string]int64{}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			fields := strings.Fields(v)
			if len(fields) > 0 {
				if n, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
					mi[strings.TrimSpace(k)] = n
				}
			}
		}
	}
	mt, ma := mi["MemTotal"]/1024, mi["MemAvailable"]/1024
	mu := mt - ma
	st, sf := mi["SwapTotal"]/1024, mi["SwapFree"]/1024
	su := st - sf

	var dused, dtotal int64
	dused, dtotal = diskUsage("/")

	conn := readIntFile("/proc/sys/net/netfilter/nf_conntrack_count", -1)
	est := establishedCount()
	upH := int64(0)
	if parts := strings.Fields(readFileTrimmed("/proc/uptime")); len(parts) > 0 {
		if f, err := strconv.ParseFloat(parts[0], 64); err == nil {
			upH = int64(f) / 3600
		}
	}
	pct := func(u, t int64) int64 {
		if t == 0 {
			return 0
		}
		return 100 * u / t
	}

	out := []string{"━━━━━━━━━━", "🖥 <b>服务器</b>"}
	out = append(out, fmt.Sprintf("⏱ 运行 %d 小时", upH))
	out = append(out, fmt.Sprintf("🧮 CPU %d%%（load %s · %d核）", cpu, load, cores))
	swap := ""
	if st > 0 {
		swap = fmt.Sprintf("　Swap %d/%d MB", su, st)
	}
	out = append(out, fmt.Sprintf("🧠 内存 %d/%d MB（%d%%）%s", mu, mt, pct(mu, mt), swap))
	if dtotal > 0 {
		out = append(out, fmt.Sprintf("🗄 磁盘 %s/%s（%d%%）", FormatBytes(float64(dused)), FormatBytes(float64(dtotal)), pct(dused, dtotal)))
	}
	connS := "n/a"
	if conn >= 0 {
		connS = strconv.FormatInt(conn, 10)
	}
	out = append(out, fmt.Sprintf("🔌 连接 conntrack %s · 活跃 %d", connS, est))
	out = append(out, fmt.Sprintf("🌐 流量 ↓%s/s ↑%s/s（累计 ↓%s ↑%s）",
		FormatBytes(rxRate), FormatBytes(txRate), FormatBytes(float64(rx1)), FormatBytes(float64(tx1))))
	return strings.Join(out, "\n"), nil
}

// diskUsage returns used/total bytes for path (os.statvfs equivalent).
func diskUsage(path string) (used, total int64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0
	}
	total = int64(st.Blocks) * int64(st.Bsize)
	used = total - int64(st.Bavail)*int64(st.Bsize)
	return used, total
}

// CertExpiry returns (days left, YYYY-MM-DD) for the PEM certificate
// at path, parsed with crypto/x509 (tgbot.py _cert_expiry used
// `openssl x509 -enddate`; same result, no subprocess).
func CertExpiry(path string) (days int, date string, ok bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, "", false
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return 0, "", false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return 0, "", false
	}
	days = int(time.Until(cert.NotAfter).Hours() / 24)
	return days, cert.NotAfter.Format("2006-01-02"), true
}

// CertStatusLine is tgbot.py _cert_status_line.
func CertStatusLine(path string) string {
	days, date, ok := CertExpiry(path)
	if !ok {
		return "证书剩余：<code>未知（未找到证书）</code>"
	}
	if days < 0 {
		return fmt.Sprintf("证书剩余：⚠️ <b>已过期 %d 天</b>（到期：%s）", -days, date)
	}
	if days <= 14 {
		return fmt.Sprintf("证书剩余：⚠️ <b>%d 天</b>（到期：%s，建议尽快续期）", days, date)
	}
	return fmt.Sprintf("证书剩余：<code>%d 天</code>（到期：%s）", days, date)
}

// ExitIPProbe returns the public egress IP as seen through the active
// exit (tgbot.py _exit_ip). The Python version ran curl as user pxout
// through the exit; the Go version does a plain HTTPS fetch with a
// short timeout — best effort, "" on failure.
func ExitIPProbe() string {
	client := &http.Client{Timeout: 2 * time.Second}
	for _, u := range []string{"https://api.ipify.org", "https://ifconfig.me/ip", "https://ipinfo.io/ip"} {
		resp, err := client.Get(u)
		if err != nil {
			continue
		}
		buf := make([]byte, 64)
		n, _ := resp.Body.Read(buf)
		resp.Body.Close()
		if ip := net.ParseIP(strings.TrimSpace(string(buf[:n]))); ip != nil && ip.To4() != nil {
			return ip.String()
		}
	}
	return ""
}
