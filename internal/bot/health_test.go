package bot

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHealthTextFrom(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	// ProbeKind: Unknown 0, Bridge 1, Node 2, EndToEnd 3.
	body := fmt.Sprintf(`{"saved_at":%q,"probes":{
		"DIRECT":[{"At":%q,"us":8000,"OK":true},{"At":%q,"us":9000,"OK":true}],
		"node1":[{"At":%q,"us":120000,"OK":true},{"At":%q,"us":0,"OK":false}],
		"quiet":[{"At":%q,"us":0,"OK":true}]},
		"kinds":{"DIRECT":2,"node1":3,"quiet":1}}`, now, now, now, now, now, now)
	path := filepath.Join(t.TempDir(), "health.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	got := HealthTextFrom(path)
	if got == "" {
		t.Fatal("HealthTextFrom must render a snapshot")
	}
	for _, want := range []string{
		"DIRECT", "（节点）", "✅ 平均 8.5ms",
		"node1", "（链路）", "❌ 1/2 失败",
		"quiet", "（桥）",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("health text missing %q:\n%s", want, got)
		}
	}
	// A name that needs escaping must not break the card HTML.
	if strings.Contains(got, "<b>DIRECT</b>（节点）") == false {
		t.Errorf("expected escaped name rendering:\n%s", got)
	}
}

func TestHealthTextFromMissing(t *testing.T) {
	if got := HealthTextFrom(filepath.Join(t.TempDir(), "nope.json")); got != "" {
		t.Fatalf("missing snapshot must render empty, got %q", got)
	}
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(empty, []byte(`{"saved_at":"2026-11-28T00:00:00Z","probes":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := HealthTextFrom(empty); got != "" {
		t.Fatalf("empty snapshot must render empty, got %q", got)
	}
}

// TestStatusIncludesHealthBlock: the health block reaches the
// status card itself (not just the renderer) when a snapshot
// exists at PGW_HEALTH_FILE.
func TestStatusIncludesHealthBlock(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	body := fmt.Sprintf(`{"saved_at":%q,"probes":{"DIRECT":[{"At":%q,"us":8000,"OK":true}]},"kinds":{"DIRECT":2}}`, now, now)
	path := filepath.Join(t.TempDir(), "health.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PGW_HEALTH_FILE", path)
	ops, _, _, _ := testLiveOps(t)
	got := ops.Status(context.Background())
	for _, want := range []string{"📈 出口健康（1h）：", "DIRECT", "（节点）", "✅ 平均 8.0ms"} {
		if !strings.Contains(got, want) {
			t.Errorf("status card missing %q:\n%s", want, got)
		}
	}
}
