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

func TestTCPQualityBreakdown(t *testing.T) {
	var d netquality.Dials
	d.Record("DIRECT", "public", "deadline", 10000)
	d.Record("hk<1>", "client", "ok", 20)
	d.Record("hk<1>", "public", "recently-dead", 0)
	s := netquality.Snapshot{At: time.Now()}
	s.TCP, s.Breakdown = d.Snapshot()
	p := filepath.Join(t.TempDir(), "snapshot")
	if err := s.Write(p); err != nil {
		t.Fatal(err)
	}
	text := qualityText(p, s.At)
	for _, v := range []string{"66.7%", "50.0%", "本机直出", "hk&lt;1&gt;", "公网来源 2/2", "172.22 网段 0/1", "失效缓存 1", "总时限 1"} {
		if !strings.Contains(text, v) {
			t.Fatal(v, text)
		}
	}
}
