package service

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// fakeSystemctl records systemctl calls and answers Status /
// UnitFileExists from preset maps. No real systemctl is ever run.
type fakeSystemctl struct {
	mu        sync.Mutex
	calls     []string
	states    map[string]string // unit -> is-active state; absent = "unknown"
	unitFiles map[string]bool   // unit -> present in list-unit-files
	fail      map[string]error  // call prefix -> error, e.g. "restart quic-proxy.service"
}

func newFakeSystemctl() *fakeSystemctl {
	return &fakeSystemctl{
		states:    map[string]string{},
		unitFiles: map[string]bool{},
		fail:      map[string]error{},
	}
}

func (f *fakeSystemctl) record(call string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	for prefix, err := range f.fail {
		if strings.HasPrefix(call, prefix) {
			return err
		}
	}
	return nil
}

func (f *fakeSystemctl) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeSystemctl) DaemonReload(ctx context.Context) error {
	return f.record("daemon-reload")
}

func (f *fakeSystemctl) Enable(ctx context.Context, unit string, now bool) error {
	call := "enable " + unit
	if now {
		call = "enable --now " + unit
	}
	return f.record(call)
}

func (f *fakeSystemctl) Disable(ctx context.Context, unit string, now bool) error {
	call := "disable " + unit
	if now {
		call = "disable --now " + unit
	}
	return f.record(call)
}

func (f *fakeSystemctl) Start(ctx context.Context, unit string) error {
	return f.record("start " + unit)
}

func (f *fakeSystemctl) Stop(ctx context.Context, unit string) error {
	return f.record("stop " + unit)
}

func (f *fakeSystemctl) Restart(ctx context.Context, unit string) error {
	return f.record("restart " + unit)
}

func (f *fakeSystemctl) Reload(ctx context.Context, unit string) error {
	return f.record("reload " + unit)
}

func (f *fakeSystemctl) Status(ctx context.Context, unit string) string {
	_ = f.record("is-active " + unit)
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.states[unit]; ok {
		return s
	}
	return "unknown"
}

func (f *fakeSystemctl) UnitFileExists(ctx context.Context, unit string) bool {
	_ = f.record("list-unit-files " + unit)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.unitFiles[unit]
}

var errFakeSystemctl = fmt.Errorf("fake systemctl failure")
