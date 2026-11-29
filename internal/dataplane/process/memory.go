package process

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Memory sampling: the LOWMEM (<=1GB host) measurement hook
// (spike §8 item 7, plan §3.4.4). The sing-box official binary is
// 76MB on disk; what it costs resident on a <=1GB host must be
// measured on the server — this package only wires the collection
// and reporting so the server run can record it. Nothing here
// guesses at a limit: SampleRSS reads the live process, Record
// keeps the samples, and the caller (the management plane / a
// periodic ticker) decides what LOWMEM policy, if any, the numbers
// imply.

// MemorySample is one RSS reading for an instance.
type MemorySample struct {
	// At is when the sample was taken.
	At time.Time
	// PID is the sampled process.
	PID int
	// RSSBytes is the resident set size in bytes (VmRSS).
	RSSBytes int64
	// ExceedsWarn is true when LowMemWarnBytes is set and this
	// sample is over it.
	ExceedsWarn bool
}

// SampleRSS reads the running instance's RSS from
// /proc/<pid>/status (VmRSS, Linux only) without recording it.
// It errors when the instance is not running or the platform has
// no /proc.
func (in *Instance) SampleRSS() (MemorySample, error) {
	pid := in.PID()
	if pid <= 0 {
		return MemorySample{}, fmt.Errorf("instance %q is not running: no RSS to sample", in.cfg.Name)
	}
	rss, err := readRSS(pid)
	if err != nil {
		return MemorySample{}, err
	}
	return MemorySample{At: time.Now(), PID: pid, RSSBytes: rss,
		ExceedsWarn: in.cfg.LowMemWarnBytes > 0 && rss > in.cfg.LowMemWarnBytes}, nil
}

// readRSS parses VmRSS (kB) from /proc/<pid>/status.
func readRSS(pid int) (int64, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, fmt.Errorf("read RSS for pid %d: %w", pid, err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				return 0, fmt.Errorf("unparsable VmRSS line %q", line)
			}
			kb, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				return 0, fmt.Errorf("unparsable VmRSS line %q: %w", line, err)
			}
			return kb * 1024, nil
		}
	}
	return 0, fmt.Errorf("no VmRSS in /proc/%d/status", pid)
}

// RecordSample samples the RSS now, appends it to the (bounded)
// history, updates last/peak, and calls OnMemorySample when set.
// The history keeps the last 100 samples; older ones are dropped.
func (in *Instance) RecordSample() (MemorySample, error) {
	sample, err := in.SampleRSS()
	if err != nil {
		return MemorySample{}, err
	}
	in.memMu.Lock()
	in.samples = append(in.samples, sample)
	if len(in.samples) > 100 {
		in.samples = in.samples[len(in.samples)-100:]
	}
	in.lastRSS = sample.RSSBytes
	if sample.RSSBytes > in.peakRSS {
		in.peakRSS = sample.RSSBytes
	}
	in.memMu.Unlock()
	if fn := in.cfg.OnMemorySample; fn != nil {
		fn(sample)
	}
	return sample, nil
}

// MemorySamples returns a copy of the recorded history, oldest first.
func (in *Instance) MemorySamples() []MemorySample {
	in.memMu.Lock()
	defer in.memMu.Unlock()
	return append([]MemorySample(nil), in.samples...)
}

// MemoryReport is the LOWMEM hook's reporting shape: last and peak
// RSS plus the full history, for the caller to log / alert on.
// It is empty (zero RSS, no samples) for an instance that never ran.
type MemoryReport struct {
	Name    string
	LastRSS int64
	PeakRSS int64
	Samples []MemorySample
}

// MemoryReport returns the current report for the instance.
func (in *Instance) MemoryReport() MemoryReport {
	in.memMu.Lock()
	defer in.memMu.Unlock()
	return MemoryReport{
		Name:    in.cfg.Name,
		LastRSS: in.lastRSS,
		PeakRSS: in.peakRSS,
		Samples: append([]MemorySample(nil), in.samples...),
	}
}
