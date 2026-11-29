package bot

import (
	"fmt"
	"html"
	"strings"

	"github.com/Xiuyixx/5GPN-X/internal/monitor"
)

// HealthFilePath is where the monitor snapshot lives: PGW_HEALTH_FILE
// or the default /var/lib/5gpn/health.json. The Bot reads it as a
// separate process — the gateway owns the file (persisted every 10
// minutes), the Bot only reads it for the status card.
func HealthFilePath() string { return monitor.HealthFilePath() }

// HealthText renders the monitor snapshot as the health block of
// the status card: one line per exit with its probe kind (桥 /
// 节点 / 链路), 1h average latency and failure count. "" when there
// is no snapshot yet (gateway never persisted, or the file holds
// no exits) — the caller omits the block.
func HealthText() string { return HealthTextFrom(HealthFilePath()) }

// HealthTextFrom renders the snapshot at path (same as HealthText,
// but testable without the production path).
func HealthTextFrom(path string) string {
	h, err := monitor.LoadSnapshotFile(path)
	if err != nil || len(h.Egress) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("📈 出口健康（1h）：")
	for _, e := range h.Egress {
		w := e.Probe1h
		var state string
		switch {
		case w.Count == 0:
			state = "暂无数据"
		case w.Fail == 0:
			state = fmt.Sprintf("✅ 平均 %s", monitor.FormatUS(w.AvgUS))
		default:
			state = fmt.Sprintf("❌ %d/%d 失败", w.Fail, w.Count)
			if w.AvgUS > 0 {
				state += fmt.Sprintf("，平均 %s", monitor.FormatUS(w.AvgUS))
			}
		}
		fmt.Fprintf(&b, "\n• <b>%s</b>（%s）：%s",
			html.EscapeString(e.Name), html.EscapeString(e.Kind.Label()), state)
	}
	return b.String()
}
