package process

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// State is an Instance's lifecycle state.
type State string

const (
	// StateStopped: no process, terminal until Start is called.
	StateStopped State = "stopped"
	// StateRunning: the mihomo process is up.
	StateRunning State = "running"
	// StateRestarting: the process exited unexpectedly and the
	// supervisor is in backoff before the next restart attempt.
	StateRestarting State = "restarting"
	// StateFailed: the process exited unexpectedly and the restart
	// policy is exhausted; a manual Start is required.
	StateFailed State = "failed"
)

// RestartPolicy bounds crash restarts: MaxRestarts supervisor
// restarts after unexpected exits, with exponential backoff from
// InitialBackoff capped at MaxBackoff. A crashing mihomo must
// never spin without limit (a tight restart loop would burn CPU
// and fill the log on a 512MB host).
type RestartPolicy struct {
	// MaxRestarts is the number of supervisor restarts allowed
	// after unexpected exits. 0 means "do not restart".
	MaxRestarts int
	// InitialBackoff is the delay before the first restart.
	InitialBackoff time.Duration
	// MaxBackoff caps the exponential growth.
	MaxBackoff time.Duration
	// CrashResetWindow is how long a bridge must run without a
	// crash before the failure count resets to 0. Without it
	// the budget was lifetime: six crashes spread over months
	// (a bad upstream once a month) permanently failed the
	// bridge. Default 10 minutes.
	CrashResetWindow time.Duration
}

// Backoff returns the delay before restart attempt n (0-based).
func (p RestartPolicy) Backoff(n int) time.Duration {
	d := p.InitialBackoff
	for i := 0; i < n && d < p.MaxBackoff; i++ {
		d *= 2
		if d > p.MaxBackoff {
			d = p.MaxBackoff
		}
	}
	if d <= 0 {
		return time.Second
	}
	return d
}

// DefaultRestartPolicy is 5 restarts, 1s doubling to 30s.
func DefaultRestartPolicy() RestartPolicy {
	return RestartPolicy{MaxRestarts: 5, InitialBackoff: time.Second, MaxBackoff: 30 * time.Second}
}

// Config is one mihomo bridge instance's settings. Empty fields
// are filled by WithDefaults.
type Config struct {
	// Systemd selects production supervision instead of a local child.
	Systemd bool
	// Name is the instance name (normally the exit name, or
	// "smart" for the router bridge). It is the config file stem,
	// the log file stem and the basis for the mihomo proxy name.
	Name string
	// BinaryPath is the mihomo binary. Default DefaultBinaryPath.
	BinaryPath string
	// ConfigPath is the bridge config JSON. Default
	// <ConfigDir>/<name>.yaml (ConfigDir defaults to
	// DefaultConfigDir).
	ConfigPath string
	// ConfigDir is used only to derive ConfigPath when ConfigPath
	// is empty. Default DefaultConfigDir.
	ConfigDir string
	// LogDir holds mihomo-<name>.log. Default DefaultLogDir.
	LogDir string
	// SocksPort is this instance's SOCKS5 listen port on
	// 127.0.0.1, allocated by PortAllocator (Manager.Add). 0
	// means "no SOCKS inbound known": the process still runs,
	// but Health/Validate report UNKNOWN instead of guessing.
	SocksPort int
	// StopTimeout is how long Stop waits after SIGTERM before
	// SIGKILL. Default 10s.
	StopTimeout time.Duration
	// GracePeriod is how long ApplyConfig waits after a restart
	// before declaring the new config healthy. Default 500ms.
	GracePeriod time.Duration
	// MaxLogBytes rotates the log when it grows past this size.
	// Default 10MB.
	MaxLogBytes int64
	// MaxLogFiles is how many rotated logs to keep (.1 .. .N).
	// Default 3.
	MaxLogFiles int
	// Restart is the crash-restart policy. Default
	// DefaultRestartPolicy().
	Restart RestartPolicy
	// SkipCheck skips the `mihomo -t` preflight in Start.
	// Only for emergencies / tests; ApplyConfig always checks.
	SkipCheck bool
	// LowMemWarnBytes, when > 0, marks a memory sample whose RSS
	// exceeds it (the LOWMEM hook, see memory.go).
	LowMemWarnBytes int64
	// OnCrash, when set, is called (outside the instance lock)
	// on every unexpected exit, before the restart backoff.
	OnCrash func(name string, err error)
	// OnMemorySample, when set, is called with every recorded
	// memory sample (the LOWMEM reporting hook).
	OnMemorySample func(MemorySample)
	// Command builds the child process (test seam). Nil means
	// exec.Command.
	Command func(name string, args ...string) *exec.Cmd
}

// WithDefaults fills every empty field with its production default.
func (c Config) WithDefaults() Config {
	if c.BinaryPath == "" {
		c.BinaryPath = DefaultBinaryPath
	}
	if c.ConfigPath == "" {
		c.ConfigPath = ConfigPathFor(c.ConfigDir, c.Name)
	}
	if c.LogDir == "" {
		c.LogDir = DefaultLogDir
	}
	if c.StopTimeout <= 0 {
		c.StopTimeout = 10 * time.Second
	}
	if c.GracePeriod <= 0 {
		c.GracePeriod = 500 * time.Millisecond
	}
	if c.MaxLogBytes <= 0 {
		c.MaxLogBytes = 10 << 20
	}
	if c.MaxLogFiles <= 0 {
		c.MaxLogFiles = 3
	}
	if c.Restart.MaxBackoff <= 0 && c.Restart.InitialBackoff <= 0 && c.Restart.MaxRestarts == 0 {
		c.Restart = DefaultRestartPolicy()
	}
	if c.Restart.InitialBackoff <= 0 {
		c.Restart.InitialBackoff = time.Second
	}
	if c.Restart.MaxBackoff <= 0 {
		c.Restart.MaxBackoff = 30 * time.Second
	}
	if c.Restart.CrashResetWindow <= 0 {
		c.Restart.CrashResetWindow = 10 * time.Minute
	}
	return c
}

func (c Config) validate() error {
	if err := ValidateInstanceName(c.Name); err != nil {
		return err
	}
	if c.BinaryPath == "" {
		return fmt.Errorf("instance %q: mihomo binary path is required", c.Name)
	}
	if c.ConfigPath == "" {
		return fmt.Errorf("instance %q: config path is required", c.Name)
	}
	if c.SocksPort < 0 || c.SocksPort > 65535 {
		return fmt.Errorf("instance %q: invalid SOCKS port %d", c.Name, c.SocksPort)
	}
	return nil
}

func (c Config) command(name string, args ...string) *exec.Cmd {
	if c.Command != nil {
		return c.Command(name, args...)
	}
	return exec.Command(name, args...)
}

// Status is a snapshot of one instance for the management plane.
type Status struct {
	Name       string
	State      State
	PID        int
	Running    bool
	SocksAddr  string
	Restarts   int
	Failures   int
	StartedAt  time.Time
	LastExitAt time.Time
	LastExit   string
	HasIPv6    bool
	LastRSS    int64
	PeakRSS    int64
}

// Instance is one mihomo SOCKS5 bridge subprocess. It is safe for
// concurrent use. The zero value is not usable; use NewInstance.
type Instance struct {
	cfg Config

	// startMu serialises Start/Stop (M33): two concurrent
	// Start calls could both pass the running check and start
	// two processes, and a Start racing a Stop in backoff could
	// have its fresh process clobbered by the old monitor's
	// terminal-state write. The monitor itself never takes
	// startMu (it only waits on cmd), so Stop's wait on done
	// cannot deadlock against it.
	startMu sync.Mutex

	mu         sync.Mutex
	cmd        *exec.Cmd
	state      State
	pid        int
	startedAt  time.Time
	restarts   int
	failures   int
	lastExitAt time.Time
	lastExit   error
	stopping   bool
	done       chan struct{} // closed on terminal state
	doneClosed bool
	stopCh     chan struct{} // closed by Stop to wake a backoff
	stopClosed bool
	tail       *tailWriter
	logFile    *os.File
	logClosed  bool

	memMu   sync.Mutex
	samples []MemorySample
	peakRSS int64
	lastRSS int64
	hasIPv6 bool
}

// NewInstance returns an Instance for cfg (defaults applied).
func NewInstance(cfg Config) (*Instance, error) {
	cfg = cfg.WithDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &Instance{cfg: cfg, state: StateStopped}, nil
}

// Name returns the instance name.
func (in *Instance) Name() string { return in.cfg.Name }

// Config returns a copy of the effective config. The SOCKS port
// can move under the instance (see SyncSocksPortFromDisk), so the
// copy is taken under the instance lock.
func (in *Instance) Config() Config {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.cfg
}

// SocksAddr returns "127.0.0.1:<port>", or "" when no SOCKS port
// is assigned. The port can move under the instance (another
// process may rewrite the on-disk bridge config with a new port),
// so it is read under the instance lock.
func (in *Instance) SocksAddr() string {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.cfg.SocksPort <= 0 {
		return ""
	}
	return fmt.Sprintf("127.0.0.1:%d", in.cfg.SocksPort)
}

// SocksPort returns the SOCKS listen port, or 0 when none is
// assigned.
func (in *Instance) SocksPort() int {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.cfg.SocksPort
}

// SyncSocksPortFromDisk re-reads the SOCKS port from the on-disk
// bridge config and adopts it when it changed (another process
// may have restarted the bridge on a new port since this instance
// was registered). It reports the current port and whether it
// changed. A missing or unparsable config leaves the port alone.
func (in *Instance) SyncSocksPortFromDisk() (int, bool) {
	port := diskBridgePort(in.cfg.ConfigPath)
	if port <= 0 {
		return in.SocksPort(), false
	}
	in.mu.Lock()
	old := in.cfg.SocksPort
	in.cfg.SocksPort = port
	in.mu.Unlock()
	return port, port != old
}

// LogPath returns the instance log path.
func (in *Instance) LogPath() string { return LogPathFor(in.cfg.LogDir, in.cfg.Name) }

// ConfigPath returns the instance config path.
func (in *Instance) ConfigPath() string { return in.cfg.ConfigPath }

// Status returns a snapshot for the management plane. Running
// is a real liveness check (see Running), not a memory-state read.
func (in *Instance) Status() Status {
	running := in.Running()
	in.mu.Lock()
	defer in.mu.Unlock()
	lastExit := ""
	if in.lastExit != nil {
		lastExit = in.lastExit.Error()
	}
	in.memMu.Lock()
	defer in.memMu.Unlock()
	socksAddr := ""
	if in.cfg.SocksPort > 0 {
		socksAddr = fmt.Sprintf("127.0.0.1:%d", in.cfg.SocksPort)
	}
	return Status{
		Name: in.cfg.Name, State: in.state, PID: in.pid,
		Running: running, SocksAddr: socksAddr,
		Restarts: in.restarts, Failures: in.failures,
		StartedAt: in.startedAt, LastExitAt: in.lastExitAt,
		LastExit: lastExit, HasIPv6: in.hasIPv6,
		LastRSS: in.lastRSS, PeakRSS: in.peakRSS,
	}
}

// markForeignDead records the unexpected death of an adopted
// bridge (the Manager's watcher found it no longer answering).
// It reports whether the transition happened: false when the
// instance was already stopped or failed, so the watcher never
// reports an intentional stop as a crash. The instance stays
// registered with its port and config, so a later Start restarts
// it as an owned process.
func (in *Instance) markForeignDead(reason error) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.state != StateRunning {
		return false
	}
	in.lastExitAt = time.Now()
	in.lastExit = reason
	in.pid = 0
	in.state = StateFailed
	return true
}

// Running reports whether the process is up right now.
// StateRestarting (in backoff) is not running.
//
// N2-2: this is a real liveness check, not a memory-state read.
// An instance whose state says Running but whose process is gone
// (a bridge ctl restarted on a new port, or an adopted bridge
// that died in another process) reports false, so the engine
// restarts it instead of dialing a dead port forever and
// reporting success.
func (in *Instance) Running() bool {
	in.mu.Lock()
	state := in.state
	pid := in.pid
	addr := ""
	if in.cfg.SocksPort > 0 {
		addr = fmt.Sprintf("127.0.0.1:%d", in.cfg.SocksPort)
	}
	in.mu.Unlock()
	if state != StateRunning {
		return false
	}
	if pid > 0 {
		// Owned child: alive unless gone or a zombie waiting
		// to be reaped.
		return !bridgeProcessDead(pid)
	}
	// Adopted: no child in this process. The foreign bridge is
	// alive exactly when it still answers SOCKS5 on this
	// instance's port — a process found by config path alone
	// proves nothing, because another process may have
	// restarted the bridge on a different port since adoption.
	if addr == "" {
		return false
	}
	return probeSOCKS5(addr)
}

// State returns the lifecycle state.
func (in *Instance) State() State { return in.Status().State }

// PID returns the child PID, or 0 when not running.
func (in *Instance) PID() int { return in.Status().PID }

// Restarts returns the supervisor restart count for the current run.
func (in *Instance) Restarts() int { return in.Status().Restarts }

// Failures returns the unexpected-exit count for the current run.
func (in *Instance) Failures() int { return in.Status().Failures }

// LastExit returns the last recorded exit error, if any.
func (in *Instance) LastExit() error {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.lastExit
}

// LastOutput returns the last lines of captured stdout/stderr
// (newest last), for diagnostics.
func (in *Instance) LastOutput() string {
	in.mu.Lock()
	tail := in.tail
	in.mu.Unlock()
	if tail == nil {
		return ""
	}
	return tail.String()
}

// Start runs the `mihomo -t` preflight (unless SkipCheck),
// then starts `mihomo -d <dir> -f <config>` with stdout/stderr
// captured to the instance log. It returns as soon as the process
// is started; crashes after that are the supervisor's job (see
// State/Restarts/LastExit). A start failure returns an error that
// includes mihomo's own output.
func (in *Instance) Start(ctx context.Context) error {
	in.startMu.Lock()
	defer in.startMu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := in.cfg.validate(); err != nil {
		return err
	}
	if info, err := os.Stat(in.cfg.BinaryPath); err != nil {
		return fmt.Errorf("start mihomo %q: binary %s: %w", in.cfg.Name, in.cfg.BinaryPath, err)
	} else if info.IsDir() || info.Mode()&0o111 == 0 {
		return fmt.Errorf("start mihomo %q: %s is not executable", in.cfg.Name, in.cfg.BinaryPath)
	}
	if _, err := os.Stat(in.cfg.ConfigPath); err != nil {
		return fmt.Errorf("start mihomo %q: config %s: %w", in.cfg.Name, in.cfg.ConfigPath, err)
	}
	if !in.cfg.SkipCheck {
		if err := CheckConfig(ctx, in.cfg.BinaryPath, in.cfg.ConfigPath); err != nil {
			return fmt.Errorf("start mihomo %q: %w", in.cfg.Name, err)
		}
	}

	in.mu.Lock()
	runningState := in.state == StateRunning || in.state == StateRestarting
	in.mu.Unlock()
	if runningState {
		if in.Running() {
			return fmt.Errorf("mihomo %q is already running", in.cfg.Name)
		}
		// Stale: the state says running but no process answers
		// (N2-2 — an adopted bridge ctl restarted on a new port,
		// or one that died in another process). Only an adopted
		// instance is safe to take over here: it has no child
		// and no monitor goroutine. An owned instance in backoff
		// (StateRestarting, or a live cmd) belongs to its
		// supervisor, which owns the recovery — taking over
		// would race it and start a second process.
		in.mu.Lock()
		owned := in.cmd != nil || in.pid != 0 || in.state == StateRestarting
		in.mu.Unlock()
		if owned {
			return fmt.Errorf("mihomo %q is already running", in.cfg.Name)
		}
		// The on-disk config may name a new port since adoption.
		// Re-read it, and refuse to start a second bridge when
		// that port already answers — the foreign bridge is up,
		// just on an address this instance has not synced to.
		if diskBridgePort(in.cfg.ConfigPath) > 0 {
			in.SyncSocksPortFromDisk()
			if addr := in.SocksAddr(); addr != "" && probeSOCKS5(addr) {
				return fmt.Errorf("mihomo %q is already running on %s (foreign bridge)", in.cfg.Name, addr)
			}
		}
		// Fall through: the reset block below re-initialises
		// the instance for a fresh start.
	} else {
		// (Re)start: the on-disk config may name a different
		// port than this instance was registered with (another
		// process rewrote it) — start on the config's port so
		// the process and the registered address agree, and the
		// dialer registered after Start points at a live port.
		in.SyncSocksPortFromDisk()
	}

	in.mu.Lock()
	in.stopping = false
	in.restarts = 0
	in.failures = 0
	in.lastExit = nil
	in.done = make(chan struct{})
	in.doneClosed = false
	in.stopCh = make(chan struct{})
	in.stopClosed = false
	in.logClosed = false
	in.mu.Unlock()

	if err := in.openLog(); err != nil {
		return fmt.Errorf("start mihomo %q: open log: %w", in.cfg.Name, err)
	}
	cmd, err := in.startProcessLocked()
	if err != nil {
		in.closeLog()
		return err
	}
	in.mu.Lock()
	in.cmd = cmd
	in.pid = cmd.Process.Pid
	in.startedAt = time.Now()
	in.state = StateRunning
	in.mu.Unlock()
	go in.monitor(cmd, nil)
	return nil
}

// startProcessLocked starts one child process, wiring stdout/stderr
// to the tail writer. The caller must hold no lock that monitor
// needs; the tail writer is set up by openLog before Start.
func (in *Instance) startProcessLocked() (*exec.Cmd, error) {
	in.mu.Lock()
	tail := in.tail
	in.mu.Unlock()
	if tail == nil {
		return nil, fmt.Errorf("mihomo %q: log is not open", in.cfg.Name)
	}
	cmd := in.cfg.command(in.cfg.BinaryPath, "-d", filepath.Dir(in.cfg.ConfigPath), "-f", in.cfg.ConfigPath)
	cmd.Stdout = tail
	cmd.Stderr = tail
	// No stdin: a bridge never reads from the terminal.
	cmd.Stdin = nil
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start mihomo %q: %w; output: %s", in.cfg.Name, err, truncateOutput(tail.String(), 2048))
	}
	return cmd, nil
}

// monitor waits on cmd, then either terminates (intentional stop
// or restart policy exhausted) or restarts after backoff.
// pendingErr carries a failed restart attempt into the next loop
// iteration without a process to wait on.
func (in *Instance) monitor(cmd *exec.Cmd, pendingErr *error) {
	for {
		var err error
		// hadProcess distinguishes a real process exit from a
		// failed restart attempt (pendingErr): only a process
		// that actually ran can have had a healthy run, so
		// only its crash may reset the failure budget.
		hadProcess := pendingErr == nil
		if pendingErr != nil {
			err = *pendingErr
			pendingErr = nil
		} else {
			err = cmd.Wait()
		}
		onCrash := in.cfg.OnCrash
		in.mu.Lock()
		in.lastExitAt = time.Now()
		pid := in.pid
		if err == nil {
			// A `run` process exiting 0 on its own is still an
			// unexpected exit: a bridge is supposed to run
			// until stopped.
			in.lastExit = fmt.Errorf("mihomo exited with status 0 (unexpected)")
		} else {
			in.lastExit = fmt.Errorf("mihomo exited: %w; output: %s", err, truncateOutput(in.tailStringLocked(), 2048))
		}
		// M25: a bridge that ran healthily for a whole
		// CrashResetWindow earns its failure budget back: a
		// crash after months of uptime is a new incident, not
		// the sixth strike of a lifetime budget.
		if hadProcess && !in.startedAt.IsZero() && time.Since(in.startedAt) >= in.cfg.Restart.CrashResetWindow {
			in.failures = 0
		}
		// N2-3: the exit reason must survive in the instance log
		// file, not just in memory. Until now an unexpected exit
		// was recorded only in LastExit (and via OnCrash, which
		// nothing wires) — a bridge that died mid-connection
		// left no trace of why. The line carries the wait
		// error (exit code / signal), the PID and the failure
		// count; the mihomo output itself is already in this
		// file above it.
		if tail := in.tail; tail != nil {
			_, _ = tail.Write([]byte(fmt.Sprintf("[crash] bridge %q pid %d exited unexpectedly: %v (failures=%d restarts=%d)\n",
				in.cfg.Name, pid, in.lastExit, in.failures+1, in.restarts)))
		}
		in.failures++
		if in.stopping {
			in.cmd = nil
			in.pid = 0
			in.state = StateStopped
			in.closeDoneLocked()
			in.closeLogLocked()
			in.mu.Unlock()
			return
		}
		if in.failures > in.cfg.Restart.MaxRestarts {
			in.cmd = nil
			in.pid = 0
			in.state = StateFailed
			in.closeDoneLocked()
			in.closeLogLocked()
			lastErr := in.lastExit
			in.mu.Unlock()
			if onCrash != nil {
				onCrash(in.cfg.Name, lastErr)
			}
			return
		}
		// Restart after backoff. restarts counts attempts made.
		// The old cmd is already waited: clear it so Stop during
		// backoff does not signal a dead process.
		in.cmd = nil
		in.pid = 0
		in.restarts++
		in.state = StateRestarting
		backoff := in.cfg.Restart.Backoff(in.restarts - 1)
		stopCh := in.stopCh
		lastErr := in.lastExit
		in.mu.Unlock()
		if onCrash != nil {
			onCrash(in.cfg.Name, lastErr)
		}
		select {
		case <-stopCh:
			in.mu.Lock()
			in.cmd = nil
			in.pid = 0
			in.state = StateStopped
			in.closeDoneLocked()
			in.closeLogLocked()
			in.mu.Unlock()
			return
		case <-time.After(backoff):
		}
		in.mu.Lock()
		if in.stopping {
			in.cmd = nil
			in.pid = 0
			in.state = StateStopped
			in.closeDoneLocked()
			in.closeLogLocked()
			in.mu.Unlock()
			return
		}
		in.mu.Unlock()
		next, startErr := in.startProcessLocked()
		if startErr != nil {
			// Treat a failed restart like another crash: loop
			// back through the failure accounting above.
			pendingErr = &startErr
			cmd = nil
			continue
		}
		in.mu.Lock()
		in.cmd = next
		in.pid = next.Process.Pid
		in.startedAt = time.Now()
		in.state = StateRunning
		in.mu.Unlock()
		cmd = next
	}
}

func (in *Instance) tailStringLocked() string {
	if in.tail == nil {
		return ""
	}
	return in.tail.String()
}

func (in *Instance) closeDoneLocked() {
	if !in.doneClosed && in.done != nil {
		close(in.done)
		in.doneClosed = true
	}
}

func (in *Instance) closeLogLocked() {
	if !in.logClosed && in.logFile != nil {
		_ = in.logFile.Close()
		in.logClosed = true
	}
}

// closeLog closes the log file (best effort, for Start failures).
func (in *Instance) closeLog() {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.closeLogLocked()
}

// Stop sends SIGTERM, waits up to StopTimeout, then SIGKILLs and
// waits again. It is idempotent: stopping a stopped/failed
// instance is a no-op. The supervisor is told first (via stopping
// + stopCh) so a process that exits on SIGTERM is a clean stop,
// not a crash to restart.
func (in *Instance) Stop() error {
	in.startMu.Lock()
	defer in.startMu.Unlock()
	in.mu.Lock()
	if in.state != StateRunning && in.state != StateRestarting {
		in.mu.Unlock()
		return nil
	}
	in.stopping = true
	if !in.stopClosed && in.stopCh != nil {
		close(in.stopCh)
		in.stopClosed = true
	}
	cmd := in.cmd
	done := in.done
	timeout := in.cfg.StopTimeout
	in.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}
	select {
	case <-done:
		return nil
	case <-time.After(timeout):
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGKILL)
	}
	select {
	case <-done:
		return nil
	case <-time.After(5 * time.Second):
	}
	// Re-check the recorded process: if the supervisor started
	// a new process since we read cmd, kill that one too
	// instead of reporting the stale process as unstoppable.
	in.mu.Lock()
	cur := in.cmd
	in.mu.Unlock()
	if cur != nil && cur != cmd && cur.Process != nil {
		_ = cur.Process.Signal(syscall.SIGKILL)
		select {
		case <-done:
			return nil
		case <-time.After(5 * time.Second):
		}
	}
	return fmt.Errorf("stop mihomo %q: process did not exit after SIGKILL", in.cfg.Name)
}

// Restart is Stop followed by Start.
func (in *Instance) Restart(ctx context.Context) error {
	if err := in.Stop(); err != nil {
		return err
	}
	return in.Start(ctx)
}

// Wait blocks until the instance reaches a terminal state
// (stopped or failed) and returns the last exit error.
func (in *Instance) Wait() error {
	in.mu.Lock()
	done := in.done
	in.mu.Unlock()
	if done == nil {
		return fmt.Errorf("mihomo %q has never been started", in.cfg.Name)
	}
	<-done
	return in.LastExit()
}

// openLog rotates the log if it is over MaxLogBytes, then opens it
// for append and installs the tail writer.
func (in *Instance) openLog() error {
	path := in.LogPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// Best-effort rotation: a rotation failure must not block a
	// start (the old log is still appendable).
	_ = in.rotateLog(path)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	in.mu.Lock()
	in.logFile = f
	in.tail = newTailWriter(f, 64)
	in.mu.Unlock()
	return nil
}

// rotateLog shifts mihomo-<name>.log to .1 (and .1 -> .2 ...)
// when it exceeds MaxLogBytes. It keeps MaxLogFiles rotations.
func (in *Instance) rotateLog(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return nil // missing log: nothing to rotate
	}
	if info.Size() <= in.cfg.MaxLogBytes {
		return nil
	}
	max := in.cfg.MaxLogFiles
	if max < 1 {
		max = 1
	}
	for i := max - 1; i >= 1; i-- {
		_ = os.Rename(fmt.Sprintf("%s.%d", path, i), fmt.Sprintf("%s.%d", path, i+1))
	}
	return os.Rename(path, path+".1")
}

// tailWriter writes to the log file and keeps the last N lines in
// memory for diagnostics (LastOutput).
type tailWriter struct {
	mu       sync.Mutex
	file     *os.File
	lines    []string
	maxLines int
	partial  string
}

func newTailWriter(file *os.File, maxLines int) *tailWriter {
	return &tailWriter{file: file, maxLines: maxLines}
}

func (w *tailWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil {
		_, _ = w.file.Write(p)
	}
	text := w.partial + string(p)
	parts := strings.Split(text, "\n")
	w.partial = parts[len(parts)-1]
	for _, line := range parts[:len(parts)-1] {
		w.lines = append(w.lines, line)
	}
	if len(w.lines) > w.maxLines {
		w.lines = w.lines[len(w.lines)-w.maxLines:]
	}
	return len(p), nil
}

func (w *tailWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	lines := append([]string(nil), w.lines...)
	if w.partial != "" {
		lines = append(lines, w.partial)
	}
	return strings.Join(lines, "\n")
}

// compile-time check that Instance's log writer is an io.Writer.
var _ io.Writer = (*tailWriter)(nil)
