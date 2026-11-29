package install

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

func TestMemoryLimitForCgroup(t *testing.T) {
	const MiB = 1 << 20
	for _, tc := range []struct {
		in   int64
		want int64
	}{
		{0, -1},
		{-1, -1},
		{48*MiB - 1, -1},
		{48 * MiB, 24 * MiB},
		{384 * MiB, 192 * MiB},
		{1024 * MiB, 512 * MiB},
	} {
		if got := MemoryLimitForCgroup(tc.in); got != tc.want {
			t.Errorf("MemoryLimitForCgroup(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestApplyStartupLimits(t *testing.T) {
	dir := t.TempDir()
	thpEnabled := filepath.Join(dir, "enabled")
	thpDefrag := filepath.Join(dir, "defrag")
	os.WriteFile(thpEnabled, []byte("[always] madvise never\n"), 0o644)
	os.WriteFile(thpDefrag, []byte("[always] madvise never\n"), 0o644)
	cgroupV2 := filepath.Join(dir, "memory.max")
	os.WriteFile(cgroupV2, []byte("402653184\n"), 0o644) // 384 MiB

	t.Setenv("GOMEMLIMIT", "")
	// Restore the previous Go memory limit afterwards: this test
	// mutates process-global runtime state.
	prev := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(prev) })

	got := ApplyStartupLimits(MemoryPaths{CgroupV2: cgroupV2, THPEnabled: thpEnabled, THPDefrag: thpDefrag})
	if got != 192<<20 {
		t.Fatalf("ApplyStartupLimits = %d, want %d", got, 192<<20)
	}
	// The limit really reached the runtime: SetMemoryLimit
	// returns the previous limit, which is now ours.
	if cur := debug.SetMemoryLimit(-1); cur != 192<<20 {
		t.Fatalf("runtime GOMEMLIMIT = %d, want %d", cur, 192<<20)
	}
	for _, knob := range []string{thpEnabled, thpDefrag} {
		data, err := os.ReadFile(knob)
		if err != nil || string(data) != "never" {
			t.Errorf("THP knob %s = %q, %v, want \"never\"", knob, data, err)
		}
	}

	// "max" (unlimited) cgroup: no limit, THP still disabled.
	os.WriteFile(cgroupV2, []byte("max\n"), 0o644)
	if got := ApplyStartupLimits(MemoryPaths{CgroupV2: cgroupV2, THPEnabled: thpEnabled, THPDefrag: thpDefrag}); got != -1 {
		t.Errorf("unlimited cgroup: ApplyStartupLimits = %d, want -1", got)
	}

	// cgroup v1 fallback when the v2 file is missing.
	v1 := filepath.Join(dir, "memory.limit_in_bytes")
	os.WriteFile(v1, []byte("268435456\n"), 0o644) // 256 MiB
	if got := ApplyStartupLimits(MemoryPaths{CgroupV2: filepath.Join(dir, "nope"), CgroupV1: v1, THPEnabled: thpEnabled, THPDefrag: thpDefrag}); got != 128<<20 {
		t.Errorf("v1 cgroup: ApplyStartupLimits = %d, want %d", got, 128<<20)
	}

	// An operator-set GOMEMLIMIT wins: nothing is overridden.
	t.Setenv("GOMEMLIMIT", "64MiB")
	if got := ApplyStartupLimits(MemoryPaths{CgroupV2: cgroupV2, THPEnabled: thpEnabled, THPDefrag: thpDefrag}); got != -1 {
		t.Errorf("GOMEMLIMIT set: ApplyStartupLimits = %d, want -1", got)
	}
}
