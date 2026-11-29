package logx

import (
	"bufio"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// Memory-profile constants from detect_memory_profile in common.sh.
const (
	// LowMemEnvVar is the environment variable that forces the memory
	// profile: LOWMEM.
	LowMemEnvVar = "LOWMEM"
	// LowMemThresholdMB is the auto-detection threshold: MemTotal <= 1300 MB
	// enables low-memory mode. (The inventory glosses this as "≤1GB"; the
	// Shell code itself uses 1300 and that is what is ported here.)
	LowMemThresholdMB = 1300
	// LowMemMakeJobs is MAKE_JOBS in low-memory mode.
	LowMemMakeJobs = 1
	// LowMemPacketCacheSize is PACKET_CACHE_SIZE in low-memory mode.
	LowMemPacketCacheSize = 20000
	// StandardPacketCacheSize is PACKET_CACHE_SIZE in standard mode.
	StandardPacketCacheSize = 500000
)

// MemoryProfile is the result of detect_memory_profile.
type MemoryProfile struct {
	// MemTotalMB is MemTotal from /proc/meminfo, in MiB (kB / 1024,
	// truncated). 0 when /proc/meminfo cannot be read — the Shell version's
	// awk pipeline then yields 0 as well, which selects low-memory mode.
	MemTotalMB int
	// LowMem reports whether low-memory mode is active.
	LowMem bool
	// MakeJobs is the bounded build job count (1 in low-memory mode,
	// nproc otherwise).
	MakeJobs int
	// PacketCacheSize is the mosdns packet cache size (20000 in low-memory
	// mode, 500000 otherwise).
	PacketCacheSize int
}

// ParseMemTotalMB extracts MemTotal (MiB) from /proc/meminfo content. It
// mirrors `awk '/MemTotal/ { printf "%d", $2 / 1024 }'`: the first MemTotal
// line's kB value divided by 1024, truncated. Missing or unparseable input
// yields 0.
func ParseMemTotalMB(r io.Reader) int {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "MemTotal:" {
			kb, err := strconv.Atoi(fields[1])
			if err != nil {
				return 0
			}
			return kb / 1024
		}
	}
	return 0
}

// ResolveLowMem applies the LOWMEM override and the auto-detection rule.
// lowmem is the value of $LOWMEM and lowmemSet reports whether it was set
// to a non-empty value (the Shell version tests `[[ -n "${LOWMEM:-}" ]]`,
// so a set-but-empty LOWMEM counts as unset and falls through to
// auto-detection). The override is case-sensitive, exactly like the Shell
// case statement: only "1", "yes", "true" and "on" enable low-memory mode;
// any other non-empty value (including "YES" or "True") disables it.
// Without an override, MemTotal <= 1300 MB enables low-memory mode.
func ResolveLowMem(lowmem string, lowmemSet bool, memTotalMB int) bool {
	if lowmemSet {
		switch lowmem {
		case "1", "yes", "true", "on":
			return true
		default:
			return false
		}
	}
	return memTotalMB <= LowMemThresholdMB
}

// DetectMemoryProfileFrom is the pure, testable core of
// DetectMemoryProfile: meminfo is /proc/meminfo content, lowmem/lowmemSet
// are the $LOWMEM override, and nproc is the CPU count used for MAKE_JOBS
// in standard mode (nproc <= 0 falls back to 2, like `nproc || echo 2`).
func DetectMemoryProfileFrom(meminfo io.Reader, lowmem string, lowmemSet bool, nproc int) MemoryProfile {
	total := ParseMemTotalMB(meminfo)
	low := ResolveLowMem(lowmem, lowmemSet, total)
	if low {
		return MemoryProfile{MemTotalMB: total, LowMem: true, MakeJobs: LowMemMakeJobs, PacketCacheSize: LowMemPacketCacheSize}
	}
	jobs := nproc
	if jobs <= 0 {
		jobs = 2
	}
	return MemoryProfile{MemTotalMB: total, LowMem: false, MakeJobs: jobs, PacketCacheSize: StandardPacketCacheSize}
}

// DetectMemoryProfile reads /proc/meminfo and $LOWMEM, resolves the profile
// and logs the Shell version's message ("Low-memory mode ENABLED (RAM:
// ...MB)..." as a warning, "Standard memory mode (RAM: ...MB)." as info).
func DetectMemoryProfile(logger *Logger) (MemoryProfile, error) {
	log := orDefault(logger)
	f, err := os.Open("/proc/meminfo")
	var meminfo io.Reader
	if err == nil {
		defer f.Close()
		meminfo = f
	} else {
		// Unreadable meminfo: ParseMemTotalMB sees no input and yields 0,
		// which selects low-memory mode — same as the Shell fallback.
		meminfo = strings.NewReader("")
	}
	lowmem, lowmemSet := os.LookupEnv(LowMemEnvVar)
	if lowmem == "" {
		lowmemSet = false
	}
	profile := DetectMemoryProfileFrom(meminfo, lowmem, lowmemSet, runtime.NumCPU())
	if profile.LowMem {
		log.Warnf("Low-memory mode ENABLED (RAM: %dMB). Reducing caches, sysctl, build jobs; iOS server is on-demand; swap will be checked.", profile.MemTotalMB)
	} else {
		log.Infof("Standard memory mode (RAM: %dMB).", profile.MemTotalMB)
	}
	return profile, nil
}
