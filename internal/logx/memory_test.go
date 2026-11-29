package logx

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseMemTotalMB(t *testing.T) {
	for _, tc := range []struct {
		body string
		want int
	}{
		{"MemTotal:       1048576 kB\nMemFree: 100 kB\n", 1024},
		{"MemTotal:        2048000 kB\n", 2000},
		{"MemTotal:        1331200 kB\n", 1300}, // exactly 1300 MiB
		{"MemTotal:        1536 kB\n", 1},       // truncated, like awk %d
		{"MemFree: 100 kB\n", 0},                // no MemTotal line
		{"", 0},
		{"MemTotal: not-a-number kB\n", 0},
	} {
		if got := ParseMemTotalMB(strings.NewReader(tc.body)); got != tc.want {
			t.Fatalf("body %q: got %d, want %d", tc.body, got, tc.want)
		}
	}
}

func TestResolveLowMem(t *testing.T) {
	for _, tc := range []struct {
		env  string
		set  bool
		mb   int
		want bool
	}{
		{"1", true, 8192, true},
		{"yes", true, 8192, true},
		{"true", true, 8192, true},
		{"on", true, 8192, true},
		// The Shell case statement is case-sensitive: "YES" is not "yes".
		{"YES", true, 8192, false},
		{"True", true, 8192, false},
		{"0", true, 512, false},
		{"no", true, 512, false},
		{"anything", true, 512, false},
		{"", false, 8192, false}, // set-but-empty counts as unset
		{"", false, 1300, true},  // threshold is inclusive
		{"", false, 1301, false},
		{"", false, 0, true}, // unreadable meminfo -> 0 MB -> low-memory
		{"", false, 1024, true},
	} {
		if got := ResolveLowMem(tc.env, tc.set, tc.mb); got != tc.want {
			t.Fatalf("env=%q set=%v mb=%d: got %v, want %v", tc.env, tc.set, tc.mb, got, tc.want)
		}
	}
}

func TestDetectMemoryProfileFrom(t *testing.T) {
	low := DetectMemoryProfileFrom(strings.NewReader("MemTotal: 524288 kB\n"), "", false, 8)
	if !low.LowMem || low.MemTotalMB != 512 || low.MakeJobs != 1 || low.PacketCacheSize != 20000 {
		t.Fatalf("low profile = %+v", low)
	}
	// LOWMEM=0 overrides a small machine into standard mode.
	std := DetectMemoryProfileFrom(strings.NewReader("MemTotal: 524288 kB\n"), "0", true, 8)
	if std.LowMem || std.MakeJobs != 8 || std.PacketCacheSize != 500000 {
		t.Fatalf("standard profile = %+v", std)
	}
	// nproc <= 0 falls back to 2, like `nproc || echo 2`.
	fallback := DetectMemoryProfileFrom(strings.NewReader("MemTotal: 8388608 kB\n"), "", false, 0)
	if fallback.MakeJobs != 2 {
		t.Fatalf("fallback jobs = %d", fallback.MakeJobs)
	}
}

func TestDetectMemoryProfileLogs(t *testing.T) {
	// Exercises the logging wrapper against the real /proc/meminfo; only
	// the message shape is asserted, the machine's RAM is not.
	var out, errOut bytes.Buffer
	profile, err := DetectMemoryProfile(New(&out, &errOut, false))
	if err != nil {
		t.Fatal(err)
	}
	combined := out.String() + errOut.String()
	if !strings.Contains(combined, "RAM: ") {
		t.Fatalf("log = %q", combined)
	}
	if profile.LowMem && !strings.Contains(combined, "Low-memory mode ENABLED") {
		t.Fatalf("lowmem log = %q", combined)
	}
	if !profile.LowMem && !strings.Contains(combined, "Standard memory mode") {
		t.Fatalf("standard log = %q", combined)
	}
}
