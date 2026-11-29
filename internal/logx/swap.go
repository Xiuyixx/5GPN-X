package logx

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// Swap environment variables, as used by collect_swap_preferences /
// ensure_swap / confirm_swap_creation / prompt_swap_size in common.sh.
const (
	// SwapEnableEnv is SWAP_ENABLE: "y"/"yes" (case-insensitive) enables
	// swap creation.
	SwapEnableEnv = "SWAP_ENABLE"
	// SwapSizeEnv is SWAP_SIZE: e.g. "1", "0.5G", "2G" ("SKIP" declines).
	SwapSizeEnv = "SWAP_SIZE"
	// SwapfilePath is the swapfile path ensure_swap manages.
	SwapfilePath = "/swapfile"
	// SwapsPath is /proc/swaps, whose line count tells whether swap exists.
	SwapsPath = "/proc/swaps"
	// FstabPath is /etc/fstab, where ensure_swap persists the swapfile.
	FstabPath = "/etc/fstab"
)

var (
	// swapSizeGBRe is the Python one-liner's pattern, full-anchored:
	// `([0-9]+(?:\.[0-9]+)?)G`.
	swapSizeGBRe = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)G$`)
	// swapSizeBareRe matches a bare number, which prompt_swap_size turns
	// into GiB by appending "G".
	swapSizeBareRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
)

// SwapSizeToBytes converts a swap size string to bytes, mirroring
// swap_size_to_bytes in common.sh (a Python one-liner): the input is
// stripped, upper-cased, gains a "G" suffix when it has none (unless empty),
// and must then fully match `([0-9]+(?:\.[0-9]+)?)G`; anything else yields 0.
func SwapSizeToBytes(s string) int64 {
	raw := strings.ToUpper(strings.TrimSpace(s))
	if raw == "" {
		return 0
	}
	if !strings.HasSuffix(raw, "G") {
		raw += "G"
	}
	m := swapSizeGBRe.FindStringSubmatch(raw)
	if m == nil {
		return 0
	}
	f, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0
	}
	return int64(f * 1024 * 1024 * 1024)
}

// ConfirmSwapCreation mirrors confirm_swap_creation's decision (after any
// interactive prompt has resolved the input): only "y" or "yes",
// case-insensitive, enable swap creation.
func ConfirmSwapCreation(input string) bool {
	switch strings.ToUpper(strings.TrimSpace(input)) {
	case "Y", "YES":
		return true
	default:
		return false
	}
}

// NormalizeSwapSize mirrors prompt_swap_size's normalisation (after any
// interactive prompt has resolved the input): an empty input defaults to
// "1"; "0", "N", "NO" or "SKIP" decline with "SKIP"; a bare number gains a
// "G" suffix; anything else that is not `<number>G` warns (via logger) and
// falls back to "1G".
func NormalizeSwapSize(input string, logger *Logger) string {
	in := strings.ToUpper(strings.TrimSpace(input))
	if in == "" {
		in = "1"
	}
	switch in {
	case "0", "N", "NO", "SKIP":
		return "SKIP"
	}
	if swapSizeBareRe.MatchString(in) {
		in += "G"
	}
	if !swapSizeGBRe.MatchString(in) {
		orDefault(logger).Warnf("无效的 swap 大小：%s，已回退到 1G。", in)
		in = "1G"
	}
	return in
}

// Prompter asks the user one interactive question (the Shell `read -r -p`
// prompts in collect_swap_preferences / confirm_swap_creation /
// prompt_swap_size). The question is printed verbatim; the answer is the
// line read, without the trailing newline.
type Prompter interface {
	Prompt(question string) (string, error)
}

// StdinPrompter is a Prompter reading answers from In and printing questions
// to Out (pass os.Stderr as Out: Shell `read -p` prints its prompt to
// stderr). A nil In or Out behaves like an empty answer / discarded output.
type StdinPrompter struct {
	In  io.Reader
	Out io.Writer
}

// Prompt implements Prompter.
func (p StdinPrompter) Prompt(question string) (string, error) {
	out := p.Out
	if out == nil {
		out = io.Discard
	}
	if _, err := io.WriteString(out, question); err != nil {
		return "", err
	}
	in := p.In
	if in == nil {
		return "", nil
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	return line, err
}

// SwapSystem abstracts the host operations ensure_swap needs, so tests can
// substitute a fake and production code never runs them implicitly.
type SwapSystem interface {
	// SwapLineCount returns the number of lines in /proc/swaps (header
	// included: 1 means "no swap"). An unreadable file counts as 1, like
	// the Shell `wc -l < /proc/swaps || echo 1` fallback.
	SwapLineCount() (int, error)
	// SwapfileExists reports whether /swapfile already exists.
	SwapfileExists() bool
	// FreeDiskMB reports free disk space in MiB for path (the Shell version
	// reads `df -Pm /`, column 4). An error means "unknown".
	FreeDiskMB(path string) (int64, error)
	// AllocateSwapfile allocates sizeBytes at /swapfile (fallocate, falling
	// back to dd) and chmods it 0600.
	AllocateSwapfile(sizeBytes int64) error
	// MakeSwap runs mkswap on /swapfile.
	MakeSwap() error
	// EnableSwap runs swapon on /swapfile.
	EnableSwap() error
	// EnsureFstabEntry appends "/swapfile none swap sw 0 0" to /etc/fstab
	// unless an entry already exists.
	EnsureFstabEntry() error
	// RemoveSwapfile deletes /swapfile, ignoring a missing file.
	RemoveSwapfile() error
}

// OSSwapSystem is the production SwapSystem: real files and commands.
type OSSwapSystem struct{}

// SwapLineCount implements SwapSystem.
func (OSSwapSystem) SwapLineCount() (int, error) {
	f, err := os.Open(SwapsPath)
	if err != nil {
		return 1, nil
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		n++
	}
	return n, sc.Err()
}

// SwapfileExists implements SwapSystem.
func (OSSwapSystem) SwapfileExists() bool {
	_, err := os.Stat(SwapfilePath)
	return err == nil
}

// FreeDiskMB implements SwapSystem by parsing `df -Pm <path>` (row 2,
// column 4), exactly like ensure_swap.
func (OSSwapSystem) FreeDiskMB(path string) (int64, error) {
	out, err := exec.Command("df", "-Pm", path).Output()
	if err != nil {
		return 0, err
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 {
		return 0, fmt.Errorf("unexpected df output: %q", string(out))
	}
	fields := strings.Fields(lines[1])
	if len(fields) < 4 {
		return 0, fmt.Errorf("unexpected df output: %q", string(out))
	}
	return strconv.ParseInt(fields[3], 10, 64)
}

// AllocateSwapfile implements SwapSystem.
func (OSSwapSystem) AllocateSwapfile(sizeBytes int64) error {
	if err := exec.Command("fallocate", "-l", strconv.FormatInt(sizeBytes, 10), SwapfilePath).Run(); err != nil {
		mib := (sizeBytes + 1024*1024 - 1) / (1024 * 1024)
		dd := exec.Command("dd", "if=/dev/zero", "of="+SwapfilePath, "bs=1M", fmt.Sprintf("count=%d", mib), "status=none")
		if err := dd.Run(); err != nil {
			return fmt.Errorf("allocate swapfile: %w", err)
		}
	}
	if err := os.Chmod(SwapfilePath, 0o600); err != nil {
		return fmt.Errorf("chmod swapfile: %w", err)
	}
	return nil
}

// MakeSwap implements SwapSystem.
func (OSSwapSystem) MakeSwap() error {
	return exec.Command("mkswap", SwapfilePath).Run()
}

// EnableSwap implements SwapSystem.
func (OSSwapSystem) EnableSwap() error {
	return exec.Command("swapon", SwapfilePath).Run()
}

// EnsureFstabEntry implements SwapSystem.
func (OSSwapSystem) EnsureFstabEntry() error {
	data, err := os.ReadFile(FstabPath)
	if err == nil && strings.Contains(string(data), "/swapfile ") {
		return nil
	}
	f, err := os.OpenFile(FstabPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.WriteString(f, "/swapfile none swap sw 0 0\n")
	return err
}

// RemoveSwapfile implements SwapSystem.
func (OSSwapSystem) RemoveSwapfile() error {
	if err := os.Remove(SwapfilePath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// SwapPreferences holds the resolved SWAP_ENABLE / SWAP_SIZE answers.
type SwapPreferences struct {
	// Enable is the resolved SWAP_ENABLE value ("" when unset).
	Enable string
	// Size is the resolved SWAP_SIZE value ("" when unset).
	Size string
}

// CollectSwapPreferences mirrors collect_swap_preferences: on a low-memory
// host without swap and without /swapfile, it interactively (only when tty
// is true) asks whether to create swap and, when enabled, which size. Env
// values already set win over prompting. It returns the resolved
// preferences without creating anything.
func CollectSwapPreferences(lowMem bool, sys SwapSystem, tty bool, prompter Prompter, envEnable, envSize string) SwapPreferences {
	prefs := SwapPreferences{Enable: envEnable, Size: envSize}
	if !lowMem {
		return prefs
	}
	if lines, _ := sys.SwapLineCount(); lines > 1 {
		return prefs
	}
	if sys.SwapfileExists() {
		return prefs
	}
	if prefs.Enable == "" && tty && prompter != nil {
		if ans, err := prompter.Prompt("检测到低内存且没有 swap，创建 swap？[y/N]: "); err == nil {
			prefs.Enable = ans
		}
	}
	if ConfirmSwapCreation(prefs.Enable) && prefs.Size == "" && tty && prompter != nil {
		if ans, err := prompter.Prompt("Swap 大小 [1G]: "); err == nil {
			if ans == "" {
				ans = "1G"
			}
			prefs.Size = ans
		}
	}
	return prefs
}

// SwapRequest is the input to EnsureSwap.
type SwapRequest struct {
	// LowMem must be true for any swap work (the Shell version returns
	// immediately otherwise).
	LowMem bool
	// Enable is $SWAP_ENABLE ("" when unset; resolved interactively when
	// TTY is true and Prompter is set).
	Enable string
	// Size is $SWAP_SIZE ("" when unset; resolved interactively when TTY
	// is true and Prompter is set, then normalised by NormalizeSwapSize).
	Size string
	// TTY reports whether stdin is a terminal (the Shell `-t 0` checks).
	TTY bool
	// Prompter asks the interactive questions; nil means "no answer".
	Prompter Prompter
}

// EnsureSwap mirrors ensure_swap in common.sh: on a low-memory host without
// swap and without /swapfile, and only with the user's explicit consent, it
// allocates, formats, enables and persists a swapfile. Every failure mode
// warns and continues without swap, exactly like the Shell version — except
// a failure to persist the fstab entry, which the Shell version (under
// set -e) treats as fatal and which is therefore returned as an error.
// It returns nil in all the "skip" cases.
func EnsureSwap(req SwapRequest, sys SwapSystem, logger *Logger) error {
	log := orDefault(logger)
	if !req.LowMem {
		return nil
	}
	if lines, _ := sys.SwapLineCount(); lines > 1 {
		log.Info("Swap already present, skipping swapfile creation.")
		return nil
	}
	if sys.SwapfileExists() {
		return nil
	}
	enable := req.Enable
	if enable == "" && req.TTY && req.Prompter != nil {
		if ans, err := req.Prompter.Prompt("检测到低内存且当前没有 swap，是否创建 swap？输入 y 开启，其它输入跳过 [y/N]: "); err == nil {
			enable = ans
		}
	}
	if !ConfirmSwapCreation(enable) {
		log.Info("Skipping swap creation by user request.")
		return nil
	}
	size := req.Size
	if size == "" && req.TTY && req.Prompter != nil {
		if ans, err := req.Prompter.Prompt("请输入 swap 大小（如 0.5/1/2 或 0.5G/1G/2G；回车默认 1）: "); err == nil {
			size = ans
		}
	}
	size = NormalizeSwapSize(size, log)
	if size == "SKIP" {
		log.Info("Skipping swap creation by user request.")
		return nil
	}
	sizeBytes := SwapSizeToBytes(size)
	if sizeBytes <= 0 {
		log.Warn("无法解析 swap 大小，已回退到 1G。")
		size = "1G"
		sizeBytes = SwapSizeToBytes(size)
	}
	swapMiB := (sizeBytes + 1024*1024 - 1) / (1024 * 1024)
	requiredMB := (swapMiB*3 + 1) / 2
	availMB, availErr := sys.FreeDiskMB("/")
	if availErr != nil || availMB < requiredMB {
		avail := "?"
		if availErr == nil {
			avail = strconv.FormatInt(availMB, 10)
		}
		log.Warnf("Not enough free disk for a %s swapfile (%sMB free, need ~%dMB); skipping.", size, avail, requiredMB)
		return nil
	}
	log.Infof("Creating %s swapfile to avoid OOM on this low-memory host...", size)
	if err := sys.AllocateSwapfile(sizeBytes); err != nil {
		log.Warn("Failed to allocate swapfile; continuing without swap.")
		_ = sys.RemoveSwapfile()
		return nil
	}
	if err := sys.MakeSwap(); err != nil {
		log.Warn("mkswap failed; skipping swap.")
		_ = sys.RemoveSwapfile()
		return nil
	}
	if err := sys.EnableSwap(); err != nil {
		log.Warn("swapon failed; skipping swap.")
		_ = sys.RemoveSwapfile()
		return nil
	}
	if err := sys.EnsureFstabEntry(); err != nil {
		return fmt.Errorf("persist swapfile in fstab: %w", err)
	}
	log.OKf("%s swapfile active.", size)
	return nil
}
