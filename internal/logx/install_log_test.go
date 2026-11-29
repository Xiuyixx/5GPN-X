package logx

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInitInstallLogAt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "5gpn-install.log")
	now := time.Date(2026, 11, 28, 5, 30, 0, 0, time.Local)

	got, err := InitInstallLogAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if got != path {
		t.Fatalf("path = %q, want %q", got, path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "[2026-11-28 05:30:00] 5GPN-X installation started\n" {
		t.Fatalf("content = %q", data)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 0600", st.Mode().Perm())
	}

	// A second init truncates, like `: > "$INSTALL_LOG"`.
	if err := os.WriteFile(path, []byte("junk\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InitInstallLogAt(path, now); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "[2026-11-28 05:30:00] 5GPN-X installation started\n" {
		t.Fatalf("after re-init content = %q", data)
	}
}

func TestInstallLogPath(t *testing.T) {
	t.Setenv(InstallLogEnv, "/tmp/custom-install.log")
	if got := InstallLogPath(); got != "/tmp/custom-install.log" {
		t.Fatalf("path = %q", got)
	}
	t.Setenv(InstallLogEnv, "")
	if got := InstallLogPath(); got != DefaultInstallLogPath {
		t.Fatalf("path = %q, want default", got)
	}
}

// The rate-limit case is the golden from tests/test_install_error_summary.sh.
func TestErrorSummaryRateLimit(t *testing.T) {
	log := `Requesting a certificate for x17.dpdns.org
An unexpected error occurred:
too many certificates (5) already issued for this exact set of identifiers in the last 168h0m0s, retry after 2026-08-17 20:59:04 UTC: see https://letsencrypt.org/docs/rate-limits/
`
	if got := ErrorSummary(strings.NewReader(log)); got != "Let's Encrypt 签发频率已达上限，可重试时间：2026-08-17 20:59:04 UTC" {
		t.Fatalf("summary = %q", got)
	}
}

func TestErrorSummaryRateLimitWithoutTimestamp(t *testing.T) {
	log := "rate limit exceeded, retry after some time\n"
	want := "Let's Encrypt 签发频率已达上限：rate limit exceeded, retry after some time"
	if got := ErrorSummary(strings.NewReader(log)); got != want {
		t.Fatalf("summary = %q, want %q", got, want)
	}
}

func TestErrorSummaryChallenge(t *testing.T) {
	if got := ErrorSummary(strings.NewReader("Some challenges have failed.\n")); !strings.Contains(got, "域名验证失败") {
		t.Fatalf("summary = %q", got)
	}
	if got := ErrorSummary(strings.NewReader("challenge foo failed\n")); !strings.Contains(got, "域名验证失败") {
		t.Fatalf("summary = %q", got)
	}
}

func TestErrorSummaryGeneric(t *testing.T) {
	// Same input as the shell test: the generic error line stays visible.
	if got := ErrorSummary(strings.NewReader("fatal stage error\n")); got != "fatal stage error" {
		t.Fatalf("summary = %q", got)
	}
	// Last matching error line wins.
	log := "starting up\nerror: first problem\nall good\nfailed to connect\ntrailing line\n"
	if got := ErrorSummary(strings.NewReader(log)); got != "failed to connect" {
		t.Fatalf("summary = %q", got)
	}
	// No keyword at all: the last line of the window.
	if got := ErrorSummary(strings.NewReader("plain\nlines\n")); got != "lines" {
		t.Fatalf("summary = %q", got)
	}
	// Empty log: empty summary.
	if got := ErrorSummary(strings.NewReader("")); got != "" {
		t.Fatalf("summary = %q", got)
	}
}

func TestErrorSummaryStripsANSIAndUsesLast80Lines(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 90; i++ {
		fmt.Fprintf(&b, "line %d\n", i)
	}
	fmt.Fprint(&b, "\x1b[0;31merror: late failure\x1b[0m\n")
	// The early lines fall out of the 80-line window; the ANSI-wrapped
	// error line is the summary, without escape codes.
	if got := ErrorSummary(strings.NewReader(b.String())); got != "error: late failure" {
		t.Fatalf("summary = %q", got)
	}

	var early strings.Builder
	fmt.Fprint(&early, "error: too early to see\n")
	for i := 0; i < 90; i++ {
		fmt.Fprintf(&early, "filler %d\n", i)
	}
	if got := ErrorSummary(strings.NewReader(early.String())); got != "filler 89" {
		t.Fatalf("summary = %q, want last line of window", got)
	}
}

func TestErrorSummaryFromLogMissingFile(t *testing.T) {
	if got := ErrorSummaryFromLog(filepath.Join(t.TempDir(), "nope.log")); got != "" {
		t.Fatalf("summary = %q", got)
	}
}

func TestExitCode(t *testing.T) {
	if got := ExitCode(nil); got != 0 {
		t.Fatalf("nil = %d", got)
	}
	if got := ExitCode(errors.New("boom")); got != 1 {
		t.Fatalf("plain = %d", got)
	}
	if got := ExitCode(WithExitCode(7, errors.New("boom"))); got != 7 {
		t.Fatalf("wrapped = %d", got)
	}
	if got := ExitCode(WithExitCode(3, nil)); got != 0 {
		t.Fatalf("nil wrapped = %d", got)
	}
	if err := WithExitCode(7, errors.New("boom")); err.Error() != "boom" {
		t.Fatalf("Error() = %q", err.Error())
	}
}

func TestRunStepSuccess(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "install.log")
	var out, errOut bytes.Buffer
	r := &Runner{LogPath: logPath, Out: &out, ErrOut: &errOut}

	step := func(w io.Writer) error {
		fmt.Fprintln(w, "verbose stdout detail")
		fmt.Fprintln(w, "verbose stderr detail")
		return nil
	}
	if err := r.RunStep("模拟成功阶段", step); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "  ✓ 模拟成功阶段\n" {
		t.Fatalf("stdout = %q", got)
	}
	if got := errOut.String(); got != "" {
		t.Fatalf("stderr = %q", got)
	}
	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logData), "verbose stdout detail") || !strings.Contains(string(logData), "verbose stderr detail") {
		t.Fatalf("log = %q", logData)
	}
	// N7: the runner itself records stage start/finish lines, so
	// the log shows the stage even when the step writes nothing.
	if !strings.Contains(string(logData), "stage started: 模拟成功阶段") || !strings.Contains(string(logData), "stage completed: 模拟成功阶段") {
		t.Fatalf("log missing stage markers: %q", logData)
	}
}

func TestRunStepFailurePreservesCodeAndSummary(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "install.log")
	var out, errOut bytes.Buffer
	r := &Runner{LogPath: logPath, Out: &out, ErrOut: &errOut}

	step := func(w io.Writer) error {
		fmt.Fprintln(w, "fatal stage error")
		return WithExitCode(7, errors.New("fatal stage error"))
	}
	err := r.RunStep("模拟失败阶段", step)
	if err == nil {
		t.Fatal("expected error")
	}
	if got := ExitCode(err); got != 7 {
		t.Fatalf("exit code = %d, want 7", got)
	}
	if got := out.String(); got != "" {
		t.Fatalf("stdout = %q", got)
	}
	gotErr := errOut.String()
	if !strings.Contains(gotErr, "✗ 模拟失败阶段") {
		t.Fatalf("stderr missing failure line: %q", gotErr)
	}
	if !strings.Contains(gotErr, "fatal stage error") {
		t.Fatalf("stderr missing error summary: %q", gotErr)
	}
	if !strings.Contains(gotErr, "详细日志: "+logPath) {
		t.Fatalf("stderr missing log path: %q", gotErr)
	}
	// N7: a failed stage is recorded in the log with its error.
	logData, readErr := os.ReadFile(logPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.Contains(string(logData), "stage started: 模拟失败阶段") || !strings.Contains(string(logData), "stage failed: 模拟失败阶段: fatal stage error") {
		t.Fatalf("log missing stage failure markers: %q", logData)
	}
}

func TestRunStepTTYProgressLine(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "install.log")
	var out, errOut bytes.Buffer
	r := &Runner{LogPath: logPath, Out: &out, ErrOut: &errOut, IsTTY: true, Color: true}

	if err := r.RunStep("阶段", func(w io.Writer) error { return nil }); err != nil {
		t.Fatal(err)
	}
	want := "  ... 阶段\r\x1b[2K  \x1b[0;32m✓\x1b[0m 阶段\n"
	if got := out.String(); got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
}

func TestRunStepPlainErrorBecomesCodeOne(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "install.log")
	r := &Runner{LogPath: logPath, Out: &bytes.Buffer{}, ErrOut: &bytes.Buffer{}}
	err := r.RunStep("阶段", func(w io.Writer) error {
		return errors.New("plain failure")
	})
	if got := ExitCode(err); got != 1 {
		t.Fatalf("exit code = %d, want 1", got)
	}
}
