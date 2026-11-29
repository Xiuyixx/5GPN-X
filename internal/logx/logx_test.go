package logx

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

func TestLoggerFormatsMatchShell(t *testing.T) {
	var out, errOut bytes.Buffer
	l := New(&out, &errOut, false)

	l.Info("hello")
	l.OK("done")
	l.Warn("careful")
	l.Error("boom")

	if got := out.String(); got != "  hello\n✓ done\n! careful\n" {
		t.Fatalf("stdout = %q", got)
	}
	if got := errOut.String(); got != "✗ boom\n" {
		t.Fatalf("stderr = %q", got)
	}
}

func TestLoggerColorMatchesInstallSh(t *testing.T) {
	var out, errOut bytes.Buffer
	l := New(&out, &errOut, true)

	l.Info("hello")
	l.OK("done")
	l.Warn("careful")
	l.Error("boom")

	// install.sh: DIM='\033[2m' wraps info's indent AND message;
	// GREEN/YELLOW/RED wrap only the ✓/!/✗ symbol.
	if got := out.String(); got != "\x1b[2m  hello\x1b[0m\n\x1b[0;32m✓\x1b[0m done\n\x1b[1;33m!\x1b[0m careful\n" {
		t.Fatalf("stdout = %q", got)
	}
	if got := errOut.String(); got != "\x1b[0;31m✗\x1b[0m boom\n" {
		t.Fatalf("stderr = %q", got)
	}
}

func TestLoggerSlogLevelsUseShellFormat(t *testing.T) {
	var out, errOut bytes.Buffer
	l := New(&out, &errOut, false)
	s := l.Slog()

	s.Info("via slog")
	s.Log(context.Background(), LevelOK, "via ok level")
	s.Warn("via warn")
	s.Error("via error")

	if got := out.String(); got != "  via slog\n✓ via ok level\n! via warn\n" {
		t.Fatalf("stdout = %q", got)
	}
	if got := errOut.String(); got != "✗ via error\n" {
		t.Fatalf("stderr = %q", got)
	}
}

func TestLoggerNilReceiverUsesDefault(t *testing.T) {
	// Must not panic; output goes to the process stdout, so only check
	// that the call returns.
	var l *Logger
	l.Info("nil logger info")
	l.OK("nil logger ok")
	l.Warn("nil logger warn")
	l.Error("nil logger error")
	l.Err("nil logger err alias")
	if l.Slog() == nil {
		t.Fatal("nil logger Slog is nil")
	}
}

func TestLoggerFormattedHelpers(t *testing.T) {
	var out bytes.Buffer
	l := New(&out, &out, false)
	l.Infof("RAM: %dMB", 512)
	l.OKf("%s swapfile active.", "1G")
	l.Warnf("disk %s", "low")
	l.Errorf("code %d", 7)
	if got := out.String(); !strings.Contains(got, "  RAM: 512MB\n") ||
		!strings.Contains(got, "✓ 1G swapfile active.\n") ||
		!strings.Contains(got, "! disk low\n") ||
		!strings.Contains(got, "✗ code 7\n") {
		t.Fatalf("formatted output = %q", got)
	}
}

func TestLoggerSlogAttrsAppended(t *testing.T) {
	var out bytes.Buffer
	l := New(&out, &out, false)
	l.Slog().Info("msg", slog.String("os", "ubuntu"), slog.Int("ram", 512))
	if got := out.String(); got != "  msg os=ubuntu ram=512\n" {
		t.Fatalf("attr output = %q", got)
	}
}
