package bot

import (
	"encoding/json"
	"fmt"
	"github.com/Xiuyixx/5GPN-X/internal/netquality"
	"html"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func qualitySummary(s netquality.Summary) string {
	if s.Total == 0 {
		return "暂无样本"
	}
	latency := "暂无成功样本"
	if s.Total > s.Failed {
		latency = fmt.Sprintf("平均 %d ms · P95 %d ms", s.Mean, s.P95)
	}
	return fmt.Sprintf("%s\n失败率 %.1f%%（%d/%d）", latency, 100*float64(s.Failed)/float64(s.Total), s.Failed, s.Total)
}
func (h *Handler) networkQuality() string {
	if h.Manager == nil {
		return "网关未配置"
	}
	path := filepath.Join(filepath.Dir(h.Manager.ExitStore().Paths().LiveExitFile()), netquality.FileName)
	return qualityText(path, time.Now())
}
func qualityText(path string, now time.Time) string {
	var s netquality.Snapshot
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &s) != nil || s.At.IsZero() {
		return "📡 网络质量\n暂无统计，请等待网关启动 10 秒后刷新。"
	}
	age := now.Sub(s.At)
	if age < 0 || age > 3*netquality.Interval {
		return "📡 网络质量\n统计已过期，请检查网关运行状态。"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "📡 <b>网络质量</b> · %d 秒前\n", int(age.Seconds()))
	if s.DNSOn {
		fmt.Fprintf(&b, "\n🌐 DNS 上游\n%s\n", qualitySummary(s.DNS))
		if total := s.Hits + s.Misses; total > 0 {
			fmt.Fprintf(&b, "缓存命中率 %.1f%%\n", 100*float64(s.Hits)/float64(total))
		}
	} else {
		b.WriteString("\n🌐 DNS 未启用\n")
	}
	fmt.Fprintf(&b, "\n🔗 TCP 建连 · 活跃 %d/%d\n%s\n", s.Active, s.Capacity, qualitySummary(s.TCP))
	if s.QUICOn {
		fmt.Fprintf(&b, "\n⚡ QUIC · 会话 %d/%d\n拨号失败 %d · 超限 %d · 截断 %d\n", s.Sessions, s.Limit, s.DialErrors, s.OverLimit, s.Truncated)
	} else {
		b.WriteString("\n⚡ QUIC 未启用\n")
	}
	name := s.Exit
	if name == "" {
		name = "未上报"
	} else if name == "local" {
		name = "本机直出"
	}
	state := "未注册"
	if s.Registered {
		state = "已注册 · IPv6 关闭或未确认"
		if s.IPv6 {
			state = "已注册 · IPv6 可用"
		}
	}
	fmt.Fprintf(&b, "\n🚀 默认出口：%s\n%s\n\n延迟与失败率取最近 %d 次以内；缓存与 QUIC 计数自网关启动累计。", html.EscapeString(name), state, netquality.Samples)
	return b.String()
}
