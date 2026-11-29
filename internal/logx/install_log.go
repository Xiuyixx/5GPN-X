package logx

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DefaultInstallLogPath is the install log path from common.sh
// (init_install_log: INSTALL_LOG defaults to /var/log/5gpn-install.log).
const DefaultInstallLogPath = "/var/log/5gpn-install.log"

// InstallLogEnv is the environment variable that overrides the install log
// path, exactly as in common.sh.
const InstallLogEnv = "INSTALL_LOG"

// InstallLogPath returns the install log path: $INSTALL_LOG when set and
// non-empty, otherwise DefaultInstallLogPath.
func InstallLogPath() string {
	if v := os.Getenv(InstallLogEnv); v != "" {
		return v
	}
	return DefaultInstallLogPath
}

// InitInstallLog initialises the install log at InstallLogPath(): it creates
// the parent directory, truncates the file, chmods it 0600 and writes the
// "[YYYY-MM-DD HH:MM:SS] 5GPN-X installation started" header line, exactly
// like init_install_log in common.sh. It returns the path used.
func InitInstallLog() (string, error) {
	return InitInstallLogAt(InstallLogPath(), time.Now())
}

// InitInstallLogAt is the testable core of InitInstallLog.
func InitInstallLogAt(path string, now time.Time) (string, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", fmt.Errorf("create install log dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", fmt.Errorf("truncate install log %s: %w", path, err)
	}
	// OpenFile only applies the mode on creation; an existing file keeps its
	// old mode, so chmod explicitly like the Shell version does.
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("chmod install log %s: %w", path, err)
	}
	if _, err := fmt.Fprintf(f, "[%s] 5GPN-X installation started\n", now.Format("2006-01-02 15:04:05")); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("write install log header: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close install log %s: %w", path, err)
	}
	return path, nil
}

// --- install_error_summary_from_log ---------------------------------------

const errorSummaryWindowLines = 80

var (
	ansiEscapeRe = regexp.MustCompile("\x1b\\[[0-9;]*m")
	// grep -Ei 'too many certificates.*retry after|rate limit.*retry after'
	rateLimitRe = regexp.MustCompile(`(?i)too many certificates.*retry after|rate limit.*retry after`)
	// sed -nE 's/.*retry after ([0-9]{4}-... UTC).*/\1/p' (case-sensitive, greedy)
	retryAfterRe = regexp.MustCompile(`retry after ([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} UTC)`)
	// grep -Eqi 'some challenges have failed|challenge.*failed'
	challengeRe = regexp.MustCompile(`(?i)some challenges have failed|challenge.*failed`)
	// grep -Ei '(error|failed|failure|cannot|missing|invalid|失败|错误|无法|不存在)'
	genericErrorRe = regexp.MustCompile(`(?i)(error|failed|failure|cannot|missing|invalid|失败|错误|无法|不存在)`)
)

// ErrorSummaryFromLog is install_error_summary_from_log: it summarises the
// last 80 lines of the install log into one actionable line. A missing or
// unreadable log yields "" (the Shell version's tail failure leaves the
// window empty, which also yields "").
func ErrorSummaryFromLog(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	return ErrorSummary(f)
}

// ErrorSummary is the pure core of ErrorSummaryFromLog, over any reader.
// Priority, verbatim from common.sh:
//
//  1. last line matching the Let's Encrypt rate-limit pattern: if it carries
//     a "retry after <timestamp> UTC", report the retry time, otherwise
//     report the whole line;
//  2. any ACME challenge failure: report the fixed "域名验证失败" hint;
//  3. last line matching a generic error keyword, otherwise the last line
//     of the window; an empty log yields "".
func ErrorSummary(r io.Reader) string {
	lines := readAllLines(r)
	if len(lines) > errorSummaryWindowLines {
		lines = lines[len(lines)-errorSummaryWindowLines:]
	}
	for i, ln := range lines {
		lines[i] = ansiEscapeRe.ReplaceAllString(ln, "")
	}

	var detail string
	for _, ln := range lines {
		if rateLimitRe.MatchString(ln) {
			detail = ln
		}
	}
	if detail != "" {
		// The Shell sed pattern is greedy (.*retry after ...), so the last
		// timestamp on the line wins.
		if m := retryAfterRe.FindAllStringSubmatch(detail, -1); len(m) > 0 {
			return "Let's Encrypt 签发频率已达上限，可重试时间：" + m[len(m)-1][1]
		}
		return "Let's Encrypt 签发频率已达上限：" + detail
	}

	if challengeRe.MatchString(strings.Join(lines, "\n")) {
		return "域名验证失败：请确认 A 记录指向本机、Cloudflare 使用灰云，并放行公网 TCP/80。"
	}

	detail = ""
	for _, ln := range lines {
		if genericErrorRe.MatchString(ln) {
			detail = ln
		}
	}
	if detail == "" && len(lines) > 0 {
		detail = lines[len(lines)-1]
	}
	return detail
}

func readAllLines(r io.Reader) []string {
	var lines []string
	br := bufio.NewReader(r)
	for {
		ln, err := br.ReadString('\n')
		ln = strings.TrimSuffix(ln, "\n")
		ln = strings.TrimSuffix(ln, "\r")
		if ln != "" || err == nil {
			lines = append(lines, ln)
		}
		if err != nil {
			break
		}
	}
	return lines
}

// --- run_install_step ------------------------------------------------------

// ExitError carries a process-like exit code alongside an error, so a step
// can preserve the Shell behaviour of returning the failing command's exit
// code (run_install_step returns "$rc", e.g. 7 in test_install_ui.sh).
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

func (e *ExitError) Unwrap() error { return e.Err }

// WithExitCode wraps err with an exit code. A nil err stays nil.
func WithExitCode(code int, err error) error {
	if err == nil {
		return nil
	}
	return &ExitError{Code: code, Err: err}
}

// ExitCode recovers the exit code from err: the code of an *ExitError, 1 for
// any other non-nil error, 0 for nil.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *ExitError
	if errors.As(err, &ee) {
		return ee.Code
	}
	return 1
}

// StepFunc is one install step. It receives a writer for the step's combined
// stdout+stderr, which the Runner appends to the install log (the Shell
// version redirects the subshell with >>"$INSTALL_LOG" 2>&1, so terminal
// output stays clean and all detail lands in the log).
//
// The Shell version runs the step as (set -e; "$@"): the first failing
// command stops the step. A StepFunc must do the same itself — return on the
// first error instead of continuing — because the Runner cannot enforce
// errexit inside an arbitrary function.
type StepFunc func(w io.Writer) error

// Runner executes install steps the way run_install_step does in common.sh.
//
//   - When IsTTY, it first prints "  ... <label>" (no newline), then clears
//     that line with "\r\033[2K" once the step finishes.
//   - On success it prints "  ✓ <label>" to Out.
//   - On failure it prints "  ✗ <label>", the one-line error summary from
//     the install log (when non-empty) and "      详细日志: <log path>" to
//     ErrOut, and returns the step's error unchanged (preserving its exit
//     code via ExitCode).
//   - Steps never roll back completed stages (the Shell callers print that
//     warning themselves).
type Runner struct {
	// LogPath is the install log file steps append to; "" means InstallLogPath().
	LogPath string
	// Out receives terminal stdout (success lines, progress line); nil means os.Stdout.
	Out io.Writer
	// ErrOut receives terminal stderr (failure lines); nil means os.Stderr.
	ErrOut io.Writer
	// IsTTY reports whether Out is a terminal, controlling the progress line.
	IsTTY bool
	// Color enables the ANSI colour codes around ✓/✗. NewRunner sets it
	// from tty; the Shell version always sets the colour variables.
	Color bool
}

// NewRunner builds a Runner for the terminal, with colour following tty.
func NewRunner(logPath string, tty bool) *Runner {
	return &Runner{LogPath: logPath, Out: os.Stdout, ErrOut: os.Stderr, IsTTY: tty, Color: tty}
}

func (r *Runner) stdout() io.Writer {
	if r.Out != nil {
		return r.Out
	}
	return os.Stdout
}

func (r *Runner) stderr() io.Writer {
	if r.ErrOut != nil {
		return r.ErrOut
	}
	return os.Stderr
}

func (r *Runner) logPath() string {
	if r.LogPath != "" {
		return r.LogPath
	}
	return InstallLogPath()
}

func (r *Runner) check() string {
	if r.Color {
		return colorGreen + "✓" + colorReset
	}
	return "✓"
}

func (r *Runner) cross() string {
	if r.Color {
		return colorRed + "✗" + colorReset
	}
	return "✗"
}

// RunStep runs step under label and reports the outcome as described above.
//
// The step's writer is the install log file, and RunStep itself records
// one timestamped line there when the stage starts and one when it
// finishes (or fails, with the error): previously the stages discarded
// their writer (`_ = w`), so a whole install left only the
// "installation started" header in /var/log/5gpn-install.log and a
// failure left no trace of which stage failed (N7). The markers
// guarantee every stage leaves at least a start/finish pair even
// when the stage itself writes nothing.
func (r *Runner) RunStep(label string, step StepFunc) error {
	out, errOut := r.stdout(), r.stderr()
	if r.IsTTY {
		fmt.Fprintf(out, "  ... %s", label)
	}
	logPath := r.logPath()
	logFile, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open install log %s: %w", logPath, err)
	}
	fmt.Fprintf(logFile, "[%s] stage started: %s\n", time.Now().Format("2006-01-02 15:04:05"), label)
	runErr := step(logFile)
	if runErr == nil {
		fmt.Fprintf(logFile, "[%s] stage completed: %s\n", time.Now().Format("2006-01-02 15:04:05"), label)
	} else {
		fmt.Fprintf(logFile, "[%s] stage failed: %s: %v\n", time.Now().Format("2006-01-02 15:04:05"), label, runErr)
	}
	_ = logFile.Close()
	if runErr == nil {
		if r.IsTTY {
			fmt.Fprint(out, "\r\033[2K")
		}
		fmt.Fprintf(out, "  %s %s\n", r.check(), label)
		return nil
	}
	if r.IsTTY {
		fmt.Fprint(out, "\r\033[2K")
	}
	fmt.Fprintf(errOut, "  %s %s\n", r.cross(), label)
	if summary := ErrorSummaryFromLog(logPath); summary != "" {
		fmt.Fprintf(errOut, "      %s\n", summary)
	}
	fmt.Fprintf(errOut, "      详细日志: %s\n", logPath)
	return runErr
}
