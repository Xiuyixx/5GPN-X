package logx

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestSwapSizeToBytes(t *testing.T) {
	const gib = int64(1024 * 1024 * 1024)
	for _, tc := range []struct {
		in   string
		want int64
	}{
		{"1", gib},
		{"1G", gib},
		{"1g", gib},
		{"2", 2 * gib},
		{"0.5", gib / 2},
		{"0.5G", gib / 2},
		{"1.5G", gib + gib/2},
		{" 2G ", 2 * gib},
		{"0", 0},
		{"", 0},
		{"abc", 0},
		{".5G", 0},
		{"1T", 0},
		{"-1G", 0},
	} {
		if got := SwapSizeToBytes(tc.in); got != tc.want {
			t.Fatalf("SwapSizeToBytes(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestConfirmSwapCreation(t *testing.T) {
	for _, in := range []string{"y", "Y", "yes", "YES", "Yes", "yEs"} {
		if !ConfirmSwapCreation(in) {
			t.Fatalf("ConfirmSwapCreation(%q) = false", in)
		}
	}
	for _, in := range []string{"", "n", "N", "no", "yep", "yeah", "1"} {
		if ConfirmSwapCreation(in) {
			t.Fatalf("ConfirmSwapCreation(%q) = true", in)
		}
	}
}

func TestNormalizeSwapSize(t *testing.T) {
	var out, errOut bytes.Buffer
	log := New(&out, &errOut, false)
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"", "1G"},
		{"1", "1G"},
		{"2", "2G"},
		{"0.5", "0.5G"},
		{"1g", "1G"},
		{"2G", "2G"},
		{"0", "SKIP"},
		{"n", "SKIP"},
		{"NO", "SKIP"},
		{"skip", "SKIP"},
	} {
		if got := NormalizeSwapSize(tc.in, log); got != tc.want {
			t.Fatalf("NormalizeSwapSize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// Invalid input warns and falls back to 1G.
	out.Reset()
	if got := NormalizeSwapSize("abc", log); got != "1G" {
		t.Fatalf("NormalizeSwapSize(abc) = %q", got)
	}
	if !strings.Contains(out.String(), "无效的 swap 大小：ABC，已回退到 1G。") {
		t.Fatalf("warn = %q", out.String())
	}
}

// fakeSwapSystem records EnsureSwap's host operations.
type fakeSwapSystem struct {
	swapLines     int
	swapfile      bool
	freeMB        int64
	freeErr       error
	allocateErr   error
	makeSwapErr   error
	enableErr     error
	fstabErr      error
	allocated     int64
	allocateCalls int
	made          bool
	enabled       bool
	fstab         bool
	removed       bool
}

func (f *fakeSwapSystem) SwapLineCount() (int, error) { return f.swapLines, nil }
func (f *fakeSwapSystem) SwapfileExists() bool        { return f.swapfile }
func (f *fakeSwapSystem) FreeDiskMB(string) (int64, error) {
	return f.freeMB, f.freeErr
}
func (f *fakeSwapSystem) AllocateSwapfile(b int64) error {
	f.allocateCalls++
	f.allocated = b
	return f.allocateErr
}
func (f *fakeSwapSystem) MakeSwap() error {
	f.made = true
	return f.makeSwapErr
}
func (f *fakeSwapSystem) EnableSwap() error {
	f.enabled = true
	return f.enableErr
}
func (f *fakeSwapSystem) EnsureFstabEntry() error {
	f.fstab = true
	return f.fstabErr
}
func (f *fakeSwapSystem) RemoveSwapfile() error {
	f.removed = true
	return nil
}

func TestEnsureSwapSkipsWhenNotLowMem(t *testing.T) {
	sys := &fakeSwapSystem{swapLines: 1, freeMB: 1 << 20}
	var out bytes.Buffer
	if err := EnsureSwap(SwapRequest{LowMem: false, Enable: "y"}, sys, New(&out, &out, false)); err != nil {
		t.Fatal(err)
	}
	if sys.allocateCalls != 0 {
		t.Fatal("allocated despite LowMem=false")
	}
}

func TestEnsureSwapSkipsWhenSwapPresent(t *testing.T) {
	sys := &fakeSwapSystem{swapLines: 3, freeMB: 1 << 20}
	var out bytes.Buffer
	if err := EnsureSwap(SwapRequest{LowMem: true, Enable: "y"}, sys, New(&out, &out, false)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Swap already present") {
		t.Fatalf("log = %q", out.String())
	}
	if sys.allocateCalls != 0 {
		t.Fatal("allocated despite existing swap")
	}
}

func TestEnsureSwapSkipsWhenSwapfileExists(t *testing.T) {
	sys := &fakeSwapSystem{swapLines: 1, swapfile: true, freeMB: 1 << 20}
	if err := EnsureSwap(SwapRequest{LowMem: true, Enable: "y"}, sys, New(&bytes.Buffer{}, &bytes.Buffer{}, false)); err != nil {
		t.Fatal(err)
	}
	if sys.allocateCalls != 0 {
		t.Fatal("allocated despite existing swapfile")
	}
}

func TestEnsureSwapDeclinedByUser(t *testing.T) {
	sys := &fakeSwapSystem{swapLines: 1, freeMB: 1 << 20}
	var out bytes.Buffer
	if err := EnsureSwap(SwapRequest{LowMem: true, Enable: "n"}, sys, New(&out, &out, false)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Skipping swap creation by user request.") {
		t.Fatalf("log = %q", out.String())
	}
	if sys.allocateCalls != 0 {
		t.Fatal("allocated despite decline")
	}
}

func TestEnsureSwapSuccess(t *testing.T) {
	sys := &fakeSwapSystem{swapLines: 1, freeMB: 1 << 20}
	var out bytes.Buffer
	if err := EnsureSwap(SwapRequest{LowMem: true, Enable: "y", Size: "1"}, sys, New(&out, &out, false)); err != nil {
		t.Fatal(err)
	}
	if sys.allocated != 1024*1024*1024 {
		t.Fatalf("allocated = %d", sys.allocated)
	}
	if !sys.made || !sys.enabled || !sys.fstab || sys.removed {
		t.Fatalf("sys = %+v", sys)
	}
	if !strings.Contains(out.String(), "1G swapfile active.") {
		t.Fatalf("log = %q", out.String())
	}
}

func TestEnsureSwapNotEnoughDisk(t *testing.T) {
	// 1G swap needs (1024*3+1)/2 = 1536 MB free.
	sys := &fakeSwapSystem{swapLines: 1, freeMB: 100}
	var out bytes.Buffer
	if err := EnsureSwap(SwapRequest{LowMem: true, Enable: "y", Size: "1"}, sys, New(&out, &out, false)); err != nil {
		t.Fatal(err)
	}
	if sys.allocateCalls != 0 {
		t.Fatal("allocated despite insufficient disk")
	}
	if !strings.Contains(out.String(), "Not enough free disk for a 1G swapfile (100MB free, need ~1536MB); skipping.") {
		t.Fatalf("log = %q", out.String())
	}
}

func TestEnsureSwapAllocateFailureWarnsAndContinues(t *testing.T) {
	sys := &fakeSwapSystem{swapLines: 1, freeMB: 1 << 20, allocateErr: errors.New("fallocate failed")}
	var out bytes.Buffer
	if err := EnsureSwap(SwapRequest{LowMem: true, Enable: "y", Size: "1"}, sys, New(&out, &out, false)); err != nil {
		t.Fatal(err)
	}
	if !sys.removed || sys.made {
		t.Fatalf("sys = %+v", sys)
	}
	if !strings.Contains(out.String(), "Failed to allocate swapfile; continuing without swap.") {
		t.Fatalf("log = %q", out.String())
	}
}

func TestEnsureSwapSkipSize(t *testing.T) {
	sys := &fakeSwapSystem{swapLines: 1, freeMB: 1 << 20}
	if err := EnsureSwap(SwapRequest{LowMem: true, Enable: "y", Size: "SKIP"}, sys, New(&bytes.Buffer{}, &bytes.Buffer{}, false)); err != nil {
		t.Fatal(err)
	}
	if sys.allocateCalls != 0 {
		t.Fatal("allocated despite SKIP size")
	}
}

type scriptPrompter struct {
	answers []string
	asked   []string
}

func (p *scriptPrompter) Prompt(q string) (string, error) {
	p.asked = append(p.asked, q)
	if len(p.answers) == 0 {
		return "", nil
	}
	ans := p.answers[0]
	p.answers = p.answers[1:]
	return ans, nil
}

func TestCollectSwapPreferencesPrompts(t *testing.T) {
	sys := &fakeSwapSystem{swapLines: 1}
	p := &scriptPrompter{answers: []string{"y", "2"}}
	prefs := CollectSwapPreferences(true, sys, true, p, "", "")
	if prefs.Enable != "y" || prefs.Size != "2" {
		t.Fatalf("prefs = %+v", prefs)
	}
	if len(p.asked) != 2 || !strings.Contains(p.asked[0], "创建 swap？") || !strings.Contains(p.asked[1], "Swap 大小") {
		t.Fatalf("asked = %q", p.asked)
	}
}

func TestCollectSwapPreferencesNoPromptWhenNotTTY(t *testing.T) {
	sys := &fakeSwapSystem{swapLines: 1}
	p := &scriptPrompter{answers: []string{"y"}}
	prefs := CollectSwapPreferences(true, sys, false, p, "", "")
	if prefs.Enable != "" || len(p.asked) != 0 {
		t.Fatalf("prefs = %+v, asked = %q", prefs, p.asked)
	}
}

func TestStdinPrompter(t *testing.T) {
	var out bytes.Buffer
	p := StdinPrompter{In: strings.NewReader("y\n"), Out: &out}
	ans, err := p.Prompt("创建 swap？[y/N]: ")
	if err != nil || ans != "y" {
		t.Fatalf("ans = %q, err = %v", ans, err)
	}
	if out.String() != "创建 swap？[y/N]: " {
		t.Fatalf("prompt output = %q", out.String())
	}
}
