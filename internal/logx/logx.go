package logx

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
)

// LevelOK is the slog level used for ok() messages. It sits between Info
// and Warn so an OK line is neither an info line nor a warning.
const LevelOK = slog.Level(2)

// ANSI colors, identical to the RED/GREEN/YELLOW/DIM/NC variables set by
// install.sh before common.sh is sourced.
const (
	colorRed    = "\033[0;31m"
	colorGreen  = "\033[0;32m"
	colorYellow = "\033[1;33m"
	colorDim    = "\033[2m"
	colorReset  = "\033[0m"
)

// shellHandler is a slog.Handler that renders records exactly like the
// common.sh log helpers instead of slog's default "time=... level=... msg=..."
// text format:
//
//	info()  -> "<DIM>  <msg><NC>\n"          stdout
//	ok()    -> "<GREEN>✓<NC> <msg>\n"        stdout
//	warn()  -> "<YELLOW>!<NC> <msg>\n"       stdout
//	err()   -> "<RED>✗<NC> <msg>\n"          stderr
//
// With color disabled the escape codes are omitted and only the layout
// (prefix + message) remains. slog attributes, if any, are appended as
// " key=value" pairs after the message.
type shellHandler struct {
	mu     *sync.Mutex
	out    io.Writer
	errOut io.Writer
	color  bool
	attrs  []slog.Attr
	groups []string
}

func (h *shellHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *shellHandler) Handle(_ context.Context, r slog.Record) error {
	var w io.Writer
	var prefix string
	switch {
	case r.Level >= slog.LevelError:
		w, prefix = h.errOut, "✗"
	case r.Level >= slog.LevelWarn:
		w, prefix = h.out, "!"
	case r.Level >= LevelOK:
		w, prefix = h.out, "✓"
	default:
		w, prefix = h.out, "  "
	}

	var b strings.Builder
	switch {
	case r.Level >= slog.LevelError && h.color:
		b.WriteString(colorRed + prefix + colorReset + " ")
	case r.Level >= slog.LevelWarn && h.color:
		b.WriteString(colorYellow + prefix + colorReset + " ")
	case r.Level >= LevelOK && h.color:
		b.WriteString(colorGreen + prefix + colorReset + " ")
	case h.color:
		// info(): the dim code wraps the two-space indent AND the message,
		// the reset comes after the message.
		b.WriteString(colorDim + prefix)
	default:
		b.WriteString(prefix)
		if r.Level >= LevelOK {
			b.WriteString(" ")
		}
	}
	b.WriteString(r.Message)
	for _, a := range h.attrs {
		writeAttr(&b, a, h.groups)
	}
	r.Attrs(func(a slog.Attr) bool {
		writeAttr(&b, a, h.groups)
		return true
	})
	if r.Level < LevelOK && h.color {
		b.WriteString(colorReset)
	}
	b.WriteString("\n")

	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(w, b.String())
	return err
}

func writeAttr(b *strings.Builder, a slog.Attr, groups []string) {
	a.Value = a.Value.Resolve()
	if a.Value.Kind() == slog.KindGroup && len(a.Value.Group()) == 0 {
		return
	}
	key := a.Key
	if len(groups) > 0 {
		key = strings.Join(append(append([]string{}, groups...), key), ".")
	}
	b.WriteString(" ")
	b.WriteString(key)
	b.WriteString("=")
	b.WriteString(a.Value.String())
}

func (h *shellHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	nh := *h
	nh.attrs = append(append([]slog.Attr{}, h.attrs...), attrs...)
	return &nh
}

func (h *shellHandler) WithGroup(name string) slog.Handler {
	nh := *h
	nh.groups = append(append([]string{}, h.groups...), name)
	return &nh
}

// Logger is the logx logger. It wraps a *slog.Logger backed by shellHandler
// so both the shell-style helpers (Info/OK/Warn/Error) and plain slog calls
// produce the common.sh output format.
type Logger struct {
	handler *shellHandler
	slog    *slog.Logger
}

// New returns a Logger writing info/ok/warn lines to out and error lines to
// errOut. When color is true the ANSI codes from install.sh are emitted.
func New(out, errOut io.Writer, color bool) *Logger {
	if out == nil {
		out = io.Discard
	}
	if errOut == nil {
		errOut = io.Discard
	}
	h := &shellHandler{mu: &sync.Mutex{}, out: out, errOut: errOut, color: color}
	return &Logger{handler: h, slog: slog.New(h)}
}

// Default returns a Logger writing to the process stdout/stderr, with color
// enabled when stdout is a terminal (the Shell version always sets the
// color variables; a non-terminal Go caller gets plain output instead).
func Default() *Logger {
	return New(os.Stdout, os.Stderr, isTerminal(os.Stdout))
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func (l *Logger) resolve() *Logger {
	if l == nil || l.slog == nil {
		return Default()
	}
	return l
}

// Slog exposes the underlying *slog.Logger for callers that log with slog
// levels directly. Records are rendered in the common.sh format.
func (l *Logger) Slog() *slog.Logger { return l.resolve().slog }

// Info mirrors info(): "  <msg>" on stdout.
func (l *Logger) Info(msg string) {
	l.resolve().slog.InfoContext(context.Background(), msg)
}

// Infof is Info with formatting.
func (l *Logger) Infof(format string, args ...any) { l.Info(fmt.Sprintf(format, args...)) }

// OK mirrors ok(): "✓ <msg>" on stdout.
func (l *Logger) OK(msg string) {
	l.resolve().slog.Log(context.Background(), LevelOK, msg)
}

// OKf is OK with formatting.
func (l *Logger) OKf(format string, args ...any) { l.OK(fmt.Sprintf(format, args...)) }

// Warn mirrors warn(): "! <msg>" on stdout.
func (l *Logger) Warn(msg string) {
	l.resolve().slog.WarnContext(context.Background(), msg)
}

// Warnf is Warn with formatting.
func (l *Logger) Warnf(format string, args ...any) { l.Warn(fmt.Sprintf(format, args...)) }

// Error mirrors err(): "✗ <msg>" on stderr.
func (l *Logger) Error(msg string) {
	l.resolve().slog.ErrorContext(context.Background(), msg)
}

// Errorf is Error with formatting.
func (l *Logger) Errorf(format string, args ...any) { l.Error(fmt.Sprintf(format, args...)) }

// Err is an alias for Error, matching the Shell helper's name err().
func (l *Logger) Err(msg string) { l.Error(msg) }

// orDefault returns l, or Default() when l is nil, so helpers that accept an
// optional logger never panic on a nil logger.
func orDefault(l *Logger) *Logger { return l.resolve() }
