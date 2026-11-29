package cert

import (
	"context"
	"fmt"
	"io"
	"os/exec"
)

// Executor runs subprocesses and reports combined stdout+stderr output.
// The error is non-nil when the command exits non-zero; the output is still
// returned in that case, matching $(cmd 2>&1) capture in the shell originals.
type Executor interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
	LookPath(name string) (string, error)
}

// RealExecutor is the production Executor backed by os/exec.
type RealExecutor struct{}

func (RealExecutor) Run(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

func (RealExecutor) LookPath(name string) (string, error) {
	return exec.LookPath(name)
}

// ServiceManager controls systemd units.
type ServiceManager interface {
	IsActive(ctx context.Context, unit string) bool
	Start(ctx context.Context, unit string) error
	Stop(ctx context.Context, unit string) error
	Restart(ctx context.Context, unit string) error
}

// SystemdServiceManager implements ServiceManager via systemctl.
type SystemdServiceManager struct {
	Exec Executor
}

func (s *SystemdServiceManager) exec() Executor {
	if s.Exec == nil {
		return RealExecutor{}
	}
	return s.Exec
}

// IsActive mirrors `systemctl is-active --quiet <unit>`.
func (s *SystemdServiceManager) IsActive(ctx context.Context, unit string) bool {
	_, err := s.exec().Run(ctx, "systemctl", "is-active", "--quiet", unit)
	return err == nil
}

// Start mirrors `systemctl start <unit>`.
func (s *SystemdServiceManager) Start(ctx context.Context, unit string) error {
	_, err := s.exec().Run(ctx, "systemctl", "start", unit)
	return err
}

// Stop mirrors `systemctl stop <unit>`.
func (s *SystemdServiceManager) Stop(ctx context.Context, unit string) error {
	_, err := s.exec().Run(ctx, "systemctl", "stop", unit)
	return err
}

// Restart mirrors `systemctl restart <unit>`.
func (s *SystemdServiceManager) Restart(ctx context.Context, unit string) error {
	_, err := s.exec().Run(ctx, "systemctl", "restart", unit)
	return err
}

// Logger receives the messages the shell originals emit via the
// info/warn/err/ok helpers in common.sh.
type Logger interface {
	Info(msg string)
	OK(msg string)
	Warn(msg string)
	Error(msg string)
}

// NopLogger discards all messages.
type NopLogger struct{}

func (NopLogger) Info(string)  {}
func (NopLogger) OK(string)    {}
func (NopLogger) Warn(string)  {}
func (NopLogger) Error(string) {}

// StdLogger writes each message verbatim plus a newline.
type StdLogger struct {
	Writer io.Writer
}

func (l *StdLogger) write(msg string) {
	if l.Writer == nil {
		return
	}
	fmt.Fprintln(l.Writer, msg)
}

func (l *StdLogger) Info(msg string)  { l.write(msg) }
func (l *StdLogger) OK(msg string)    { l.write(msg) }
func (l *StdLogger) Warn(msg string)  { l.write(msg) }
func (l *StdLogger) Error(msg string) { l.write(msg) }
