package service

import (
	"context"
	"os/exec"
	"strings"
)

// Systemctl is the injectable interface for every systemctl call this
// package makes. Production code uses RealSystemctl; tests inject a fake
// (see fake_test.go) so no test ever runs systemctl.
type Systemctl interface {
	// DaemonReload runs `systemctl daemon-reload`.
	DaemonReload(ctx context.Context) error
	// Enable runs `systemctl enable [--quiet] [--now] <unit>`.
	Enable(ctx context.Context, unit string, now bool) error
	// Disable runs `systemctl disable [--now] <unit>`.
	Disable(ctx context.Context, unit string, now bool) error
	// Start runs `systemctl start <unit>`.
	Start(ctx context.Context, unit string) error
	// Stop runs `systemctl stop <unit>`.
	Stop(ctx context.Context, unit string) error
	// Restart runs `systemctl restart <unit>`.
	Restart(ctx context.Context, unit string) error
	// Reload runs `systemctl reload <unit>` (the unit's
	// ExecReload; for 5gpn-go.service that is `kill -HUP
	// $MAINPID`, the N6 hot reload — the gateway re-reads its
	// rules and current exit without restarting).
	Reload(ctx context.Context, unit string) error
	// Status runs `systemctl is-active <unit>` and returns the raw state
	// ("active", "inactive", "failed", ...). Like the shell original
	// (`systemctl is-active "$svc" 2>/dev/null || echo "unknown"`), an
	// error is reported as "unknown", never as a Go error.
	Status(ctx context.Context, unit string) string
	// UnitFileExists reports whether `systemctl list-unit-files` lists
	// <unit>, mirroring the show_status tgbot check.
	UnitFileExists(ctx context.Context, unit string) bool
}

// RealSystemctl shells out to systemctl. Every call passes --quiet where
// the shell originals did, so output stays silent on success.
type RealSystemctl struct{}

func (RealSystemctl) DaemonReload(ctx context.Context) error {
	return exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
}

func (RealSystemctl) Enable(ctx context.Context, unit string, now bool) error {
	args := []string{"enable", "--quiet"}
	if now {
		args = append(args, "--now")
	}
	args = append(args, unit)
	return exec.CommandContext(ctx, "systemctl", args...).Run()
}

func (RealSystemctl) Disable(ctx context.Context, unit string, now bool) error {
	args := []string{"disable"}
	if now {
		args = append(args, "--now")
	}
	args = append(args, unit)
	return exec.CommandContext(ctx, "systemctl", args...).Run()
}

func (RealSystemctl) Start(ctx context.Context, unit string) error {
	return exec.CommandContext(ctx, "systemctl", "start", unit).Run()
}

func (RealSystemctl) Stop(ctx context.Context, unit string) error {
	return exec.CommandContext(ctx, "systemctl", "stop", unit).Run()
}

func (RealSystemctl) Restart(ctx context.Context, unit string) error {
	return exec.CommandContext(ctx, "systemctl", "restart", unit).Run()
}

func (RealSystemctl) Reload(ctx context.Context, unit string) error {
	return exec.CommandContext(ctx, "systemctl", "reload", unit).Run()
}

func (RealSystemctl) Status(ctx context.Context, unit string) string {
	out, err := exec.CommandContext(ctx, "systemctl", "is-active", unit).Output()
	if err != nil {
		return "unknown"
	}
	if s := strings.TrimSpace(string(out)); s != "" {
		return s
	}
	return "unknown"
}

func (RealSystemctl) UnitFileExists(ctx context.Context, unit string) bool {
	out, err := exec.CommandContext(ctx, "systemctl", "list-unit-files").Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == unit {
			return true
		}
	}
	return false
}

// IsActive is the `systemctl is-active --quiet` predicate: true only when
// the unit reports "active".
func IsActive(ctx context.Context, ctl Systemctl, unit string) bool {
	return ctl.Status(ctx, unit) == "active"
}
