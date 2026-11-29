// Package trace carries one layered diagnosis: the step-by-step
// record a probe (or any multi-stage check) leaves behind.
//
// It is deliberately small: a Trace is a value the caller prints or
// renders, not a log sink (logging stays in internal/logx). The
// layer order is fixed — ingress → policy → egress → connect → app
// — so a reader can tell at a glance which layer a failure belongs
// to.
package trace

import (
	"fmt"
	"strings"
)

// Stage is one diagnosis layer.
type Stage string

const (
	// StageIngress is the local entry point (probe origin).
	StageIngress Stage = "ingress"
	// StagePolicy is the policy-engine decision.
	StagePolicy Stage = "policy"
	// StageEgress is the egress (exit) resolution.
	StageEgress Stage = "egress"
	// StageConnect is the TCP dial to the target.
	StageConnect Stage = "connect"
	// StageApp is the application-layer check (TLS handshake).
	StageApp Stage = "app"
)

// label is the human-readable layer name, in step order.
func (s Stage) label() string {
	switch s {
	case StageIngress:
		return "入口"
	case StagePolicy:
		return "策略"
	case StageEgress:
		return "出口"
	case StageConnect:
		return "连接"
	case StageApp:
		return "应用层"
	}
	return string(s)
}

// Status is one step's outcome.
type Status string

const (
	// StatusOK means the layer passed.
	StatusOK Status = "ok"
	// StatusWarn means the layer passed with a caveat worth showing.
	StatusWarn Status = "warn"
	// StatusFail means the layer failed; the diagnosis stops here.
	StatusFail Status = "fail"
	// StatusSkipped means the layer does not apply to this target.
	StatusSkipped Status = "skipped"
)

func (s Status) mark() string {
	switch s {
	case StatusOK:
		return "✓"
	case StatusWarn:
		return "!"
	case StatusFail:
		return "✗"
	}
	return "–"
}

// Step is one recorded layer outcome.
type Step struct {
	Stage   Stage
	Status  Status
	Message string
	Err     error
}

// Trace is one diagnosis run.
type Trace struct {
	Kind   string // e.g. "probe"
	Target string
	Origin string // e.g. "local"
	Steps  []Step
}

// New builds an empty Trace.
func New(kind, target, origin string) *Trace {
	return &Trace{Kind: kind, Target: target, Origin: origin}
}

// Step appends a layer outcome.
func (t *Trace) Step(stage Stage, status Status, format string, args ...any) {
	t.Steps = append(t.Steps, Step{Stage: stage, Status: status, Message: fmt.Sprintf(format, args...)})
}

// Fail appends a failing layer outcome and records the cause.
func (t *Trace) Fail(stage Stage, err error, format string, args ...any) {
	t.Steps = append(t.Steps, Step{Stage: stage, Status: StatusFail, Message: fmt.Sprintf(format, args...), Err: err})
}

// OK reports whether no step failed.
func (t *Trace) OK() bool {
	for _, s := range t.Steps {
		if s.Status == StatusFail {
			return false
		}
	}
	return true
}

// String renders the trace as numbered layers, one per line.
func (t *Trace) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "probe %s\n", t.Target)
	for i, s := range t.Steps {
		fmt.Fprintf(&b, "[%d] %s %s — %s", i+1, s.Stage.label(), s.Status.mark(), s.Message)
		if s.Err != nil {
			fmt.Fprintf(&b, ": %v", s.Err)
		}
		b.WriteByte('\n')
	}
	return b.String()
}
