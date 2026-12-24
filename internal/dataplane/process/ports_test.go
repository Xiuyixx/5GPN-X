package process

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestPortAllocatorBaseAndMaxPlusOne(t *testing.T) {
	a := NewPortAllocator(7891)
	p1, err := a.Allocate("one")
	if err != nil {
		t.Fatal(err)
	}
	if p1 != 7891 {
		t.Fatalf("first port = %d, want 7891", p1)
	}
	p2, err := a.Allocate("two")
	if err != nil {
		t.Fatal(err)
	}
	if p2 != 7892 {
		t.Fatalf("second port = %d, want 7892 (max+1)", p2)
	}
	if got := a.MaxUsed(); got != 7892 {
		t.Fatalf("MaxUsed = %d, want 7892", got)
	}
	// Delete "one" and re-add: the new port must be max+1 (7893),
	// not a reuse of 7891 — the surviving instance still holds it
	// only in the sense that re-adding must not collide with any
	// live holder; here 7891 is free but max+1 is still the rule.
	a.Release(p1)
	p3, err := a.Allocate("three")
	if err != nil {
		t.Fatal(err)
	}
	if p3 != 7893 {
		t.Fatalf("re-add port = %d, want 7893 (max+1, not count-based)", p3)
	}
}

func TestPortAllocatorSkipsBusyPorts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:7891")
	if err != nil {
		t.Skipf("cannot occupy 7891: %v", err)
	}
	defer ln.Close()
	a := NewPortAllocator(7891)
	p, err := a.Allocate("one")
	if err != nil {
		t.Fatal(err)
	}
	if p == 7891 {
		t.Fatalf("allocator handed out 7891 while another process holds it")
	}
	if p != 7892 {
		t.Fatalf("port = %d, want 7892", p)
	}
}

func TestPortAllocatorSkipsBookedPorts(t *testing.T) {
	a := NewPortAllocator(7891)
	a.MarkUsed(7895, "other")
	p, err := a.Allocate("one")
	if err != nil {
		t.Fatal(err)
	}
	if p != 7896 {
		t.Fatalf("port = %d, want 7896 (max booked + 1)", p)
	}
}

func TestScanConfigDir(t *testing.T) {
	dir := t.TempDir()
	bridge := `{"socks-port":7901,"allow-lan":false}`
	if err := os.WriteFile(filepath.Join(dir, "jp.yaml"), []byte(bridge), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notjson.yaml"), []byte(`{oops`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignore me"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"zero.yaml": `{"socks-port":0}`, "high.yaml": `{"socks-port":65536}`,
		"wrong-type.yaml": `{"socks-port":"7891"}`, "backup.yaml.bak": bridge, "ignored.json": bridge,
	} {
		writeConfig(t, dir, name, data)
	}
	ports, err := ScanConfigDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 1 || ports["jp"] != 7901 {
		t.Fatalf("ports = %v, want jp=7901", ports)
	}
	if _, ok := ports["notjson"]; ok {
		t.Fatalf("unparsable config should be skipped, got %v", ports)
	}
	if _, err := ScanConfigDir(filepath.Join(dir, "missing")); err != nil {
		t.Fatalf("missing dir should yield no ports and no error: %v", err)
	}
}
