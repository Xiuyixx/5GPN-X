package bot

import (
	"github.com/Xiuyixx/5GPN-X/internal/netquality"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNetworkQuality(t *testing.T) {
	screenHas(t, StatusKB(), "📡 网络质量", "act:quality")
	path := filepath.Join(t.TempDir(), "stats")
	now := time.Now()
	s := netquality.Snapshot{At: now, Exit: "<demo>", TCP: netquality.Summary{Total: 2, Failed: 1, P95: 35}, DNSOn: true, Hits: 3, Misses: 1, QUICOn: true, Truncated: 7}
	if err := s.Write(path); err != nil {
		t.Fatal(err)
	}
	text := qualityText(path, now.Add(time.Second))
	for _, want := range []string{"&lt;demo&gt;", "P95 35 ms", "50.0%", "75.0%", "截断 7", "暂无样本"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %s: %s", want, text)
		}
	}
	if !strings.Contains(qualityText(path, now.Add(time.Minute)), "已过期") {
		t.Fatal("stale snapshot shown")
	}
}
