package logx

import (
	"errors"
	"testing"
)

// fakeDropInStore records drop-in operations without touching systemd.
type fakeDropInStore struct {
	written  map[string]string
	removed  []string
	reloads  int
	writeErr error
}

func (f *fakeDropInStore) WriteDropIn(service, name string, content []byte) error {
	if f.writeErr != nil {
		return f.writeErr
	}
	if f.written == nil {
		f.written = map[string]string{}
	}
	f.written[service+"/"+name] = string(content)
	return nil
}

func (f *fakeDropInStore) RemoveDropIn(service, name string) error {
	f.removed = append(f.removed, service+"/"+name)
	return nil
}

func (f *fakeDropInStore) DaemonReload() error {
	f.reloads++
	return nil
}

func TestApplyLowMemGoLimitsLow(t *testing.T) {
	store := &fakeDropInStore{}
	if err := ApplyLowMemGoLimits(true, store); err != nil {
		t.Fatal(err)
	}
	want := "[Service]\nEnvironment=GOGC=50 GOMEMLIMIT=64MiB\n"
	for _, svc := range []string{"5gpn-go"} {
		if got := store.written[svc+"/lowmem.conf"]; got != want {
			t.Fatalf("%s drop-in = %q, want %q", svc, got, want)
		}
	}
	if len(store.removed) != 0 {
		t.Fatalf("removed = %v", store.removed)
	}
	if store.reloads != 1 {
		t.Fatalf("reloads = %d", store.reloads)
	}
}

func TestApplyLowMemGoLimitsStandard(t *testing.T) {
	store := &fakeDropInStore{}
	if err := ApplyLowMemGoLimits(false, store); err != nil {
		t.Fatal(err)
	}
	if len(store.written) != 0 {
		t.Fatalf("written = %v", store.written)
	}
	if len(store.removed) != 1 || store.removed[0] != "5gpn-go/lowmem.conf" {
		t.Fatalf("removed = %v", store.removed)
	}
	if store.reloads != 1 {
		t.Fatalf("reloads = %d", store.reloads)
	}
}

func TestApplyLowMemGoLimitsWriteError(t *testing.T) {
	store := &fakeDropInStore{writeErr: errors.New("read-only filesystem")}
	if err := ApplyLowMemGoLimits(true, store); err == nil {
		t.Fatal("expected error")
	}
	if store.reloads != 0 {
		t.Fatal("daemon-reload ran despite write failure")
	}
}
