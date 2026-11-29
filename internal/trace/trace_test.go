package trace

import (
	"errors"
	"strings"
	"testing"
)

func TestTraceStringAndOK(t *testing.T) {
	tr := New("probe", "example.com:443", "local")
	tr.Step(StageIngress, StatusOK, "probe 本地发起")
	tr.Step(StagePolicy, StatusOK, "RULE → 直连")
	if !tr.OK() {
		t.Fatal("trace with no failures must be OK")
	}
	out := tr.String()
	if !strings.Contains(out, "[1] 入口 ✓") || !strings.Contains(out, "[2] 策略 ✓") {
		t.Fatalf("unexpected render:\n%s", out)
	}
	tr.Fail(StageConnect, errors.New("refused"), "TCP 拨号失败")
	if tr.OK() {
		t.Fatal("trace with a failure must not be OK")
	}
	if !strings.Contains(tr.String(), "refused") {
		t.Fatalf("failure cause missing:\n%s", tr.String())
	}
}
