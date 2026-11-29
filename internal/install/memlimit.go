package install

import (
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// Startup memory management (P7, 5gpn-next install.sh §6 /
// 5gpn-next's dot.go memory notes).
//
// Two things happen at gateway startup, before the runtime serves:
//
//  1. Transparent huge pages are disabled (best-effort): THP
//     backing a Go heap causes latency spikes and RSS bloat under
//     relay load. The installer also ships a
//     disable-transparent-huge-pages.service unit (host.ApplyTuning);
//     this is the in-process belt-and-braces for a binary started
//     outside systemd, and it never fails startup.
//  2. GOMEMLIMIT is set from the cgroup ceiling: half the cgroup
//     limit is reserved for kernel slab (socket buffers, conntrack,
//     page cache charged to the cgroup), which GOMEMLIMIT does not
//     constrain — 5gpn-next's production OOM post-mortem was anon
//     132 MB + slab 123 MB = 255 MB against a 256 MB ceiling, with
//     the Go heap itself under its limit. A cgroup limit under
//     48 MiB leaves nothing worth reserving and is ignored.
//
// An operator-set GOMEMLIMIT (env, or the low-memory drop-in's
// GOGC=50/GOMEMLIMIT=64MiB) always wins: ApplyStartupLimits does
// not override it.
//
// Paths are injectable so tests can point at temp files; the zero
// value means the production /sys paths.
type MemoryPaths struct {
	// CgroupV2 is memory.max (cgroup v2). Default
	// /sys/fs/cgroup/memory.max.
	CgroupV2 string
	// CgroupV1 is memory.limit_in_bytes (cgroup v1). Default
	// /sys/fs/cgroup/memory/memory.limit_in_bytes.
	CgroupV1 string
	// THPEnabled / THPDefrag are the transparent-hugepage knobs.
	// Defaults under /sys/kernel/mm/transparent_hugepage/.
	THPEnabled string
	THPDefrag  string
}

func (p MemoryPaths) withDefaults() MemoryPaths {
	if p.CgroupV2 == "" {
		p.CgroupV2 = "/sys/fs/cgroup/memory.max"
	}
	if p.CgroupV1 == "" {
		p.CgroupV1 = "/sys/fs/cgroup/memory/memory.limit_in_bytes"
	}
	if p.THPEnabled == "" {
		p.THPEnabled = "/sys/kernel/mm/transparent_hugepage/enabled"
	}
	if p.THPDefrag == "" {
		p.THPDefrag = "/sys/kernel/mm/transparent_hugepage/defrag"
	}
	return p
}

// minCgroupForGOMEMLIMIT is the smallest cgroup ceiling worth
// deriving a Go memory limit from: below it, half the ceiling is
// too small for the runtime to run in at all.
const minCgroupForGOMEMLIMIT = 48 << 20

// MemoryLimitForCgroup derives the Go heap limit from a cgroup
// memory ceiling: half the ceiling, reserving the other half for
// kernel slab. It returns -1 (no limit) when the ceiling is
// unknown (<= 0) or too small to split.
func MemoryLimitForCgroup(limitBytes int64) int64 {
	if limitBytes <= 0 || limitBytes < minCgroupForGOMEMLIMIT {
		return -1
	}
	return limitBytes / 2
}

// readCgroupLimit reads the cgroup memory ceiling in bytes: v2
// memory.max first ("max" = unlimited), then the v1 file. It
// returns -1 when no ceiling is known or it is effectively
// unlimited.
func readCgroupLimit(p MemoryPaths) int64 {
	if data, err := os.ReadFile(p.CgroupV2); err == nil {
		if strings.TrimSpace(string(data)) != "max" {
			if n, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64); err == nil && n > 0 {
				return n
			}
		}
		return -1
	}
	if data, err := os.ReadFile(p.CgroupV1); err == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64); err == nil && n > 0 && n < 1<<62 {
			return n
		}
	}
	return -1
}

// ApplyStartupLimits disables transparent huge pages (best-effort)
// and, unless GOMEMLIMIT is already set in the environment, sets
// the Go heap limit from the cgroup ceiling (see
// MemoryLimitForCgroup). It returns the applied limit in bytes,
// or -1 when no limit was applied. It never returns an error:
// startup must not fail on memory tuning.
func ApplyStartupLimits(paths MemoryPaths) int64 {
	p := paths.withDefaults()
	for _, knob := range []string{p.THPEnabled, p.THPDefrag} {
		_ = os.WriteFile(knob, []byte("never"), 0o644)
	}
	if os.Getenv("GOMEMLIMIT") != "" {
		return -1
	}
	limit := MemoryLimitForCgroup(readCgroupLimit(p))
	if limit <= 0 {
		return -1
	}
	debug.SetMemoryLimit(limit)
	return limit
}
