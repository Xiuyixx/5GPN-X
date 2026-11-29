package bot

import (
	"strings"
	"testing"
)

// TestSystemMetricsSuccess renders the server block on a normal
// system (this host has /proc).
func TestSystemMetricsSuccess(t *testing.T) {
	got, err := SystemMetrics()
	if err != nil {
		t.Fatalf("SystemMetrics: %v", err)
	}
	if !strings.Contains(got, "🖥 <b>服务器</b>") || !strings.Contains(got, "CPU ") {
		t.Fatalf("SystemMetrics = %q", got)
	}
}

// TestSystemMetricsFailure (M14 D27): without a readable /proc/stat
// the sampler reports an error instead of rendering a degraded
// block with 0s — the caller appends the old failure line.
func TestSystemMetricsFailure(t *testing.T) {
	old := procRoot
	procRoot = t.TempDir() // empty dir: no stat file
	t.Cleanup(func() { procRoot = old })
	got, err := SystemMetrics()
	if err == nil {
		t.Fatalf("SystemMetrics without /proc/stat = %q, want error", got)
	}
	if !strings.Contains(err.Error(), "/proc/stat") {
		t.Fatalf("SystemMetrics error = %v, want /proc/stat mention", err)
	}
}
