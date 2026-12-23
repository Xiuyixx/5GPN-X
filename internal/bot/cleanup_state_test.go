package bot

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestStateStoreCleanupRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := NewStateStore(path, "")
	for mid := int64(1); mid <= 21; mid++ {
		if err := s.QueueCleanup(-10, mid); err != nil {
			t.Fatal(err)
		}
	}
	for _, pair := range [][2]int64{{-10, 21}, {11, 21}, {0, 1}, {-10, 0}} {
		if err := s.QueueCleanup(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := s.PendingCleanup()
	if ids := snapshot[-10]; len(snapshot) != 2 || len(ids) != 20 || ids[0] != 2 || ids[19] != 21 {
		t.Fatalf("queue = %v", snapshot)
	}
	snapshot[-10][0] = 99
	delete(snapshot, 11)
	if !s.Accept(42) {
		t.Fatal("Accept failed")
	}
	s = NewStateStore(path, "")
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	if got := s.PendingCleanup(); got[-10][0] != 2 || !slices.Equal(got[11], []int64{21}) {
		t.Fatalf("reloaded = %v", got)
	}
	for _, chat := range []int64{11, 11, -10} {
		if err := s.FinishCleanup(chat, 21); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	if got := s.PendingCleanup(); len(got) != 1 || len(got[-10]) != 19 || slices.Contains(got[-10], 21) || s.Last() != 42 {
		t.Fatalf("after cleanup = %v, offset = %d", got, s.Last())
	}
}

func TestStateStoreCleanupLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := NewStateStore(path, "")
	for _, data := range []string{`{"cleanup":{"1":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,2,0,-1],"0":[1],"2":[]}}`, `{"offset":42}`} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := s.Load(); err != nil {
			t.Fatal(err)
		}
		got := s.PendingCleanup()
		if s.Last() == 42 {
			if len(got) != 0 {
				t.Fatalf("legacy file retained cleanup: %v", got)
			}
		} else if len(got) != 1 || len(got[1]) != 20 || got[1][0] != 3 || got[1][19] != 2 {
			t.Fatalf("normalized = %v", got)
		}
	}
}

func TestStateStorePanelSaveRetry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	s := NewStateStore(path, "")
	for _, op := range []struct {
		name string
		save func(int64, int64) error
		mid  int64
	}{
		{"first console", s.SetConsole, 1}, {"replace console", s.SetConsole, 2}, {"queue", s.QueueCleanup, 1}, {"finish", s.FinishCleanup, 1},
	} {
		prev, exists := s.Console()[7]
		pending := s.PendingCleanup()[7]
		s.Path = dir // rename over a directory must fail, even as root.
		if err := op.save(7, op.mid); err == nil {
			t.Fatalf("%s: expected save error", op.name)
		}
		if got, ok := s.Console()[7]; got != prev || ok != exists || !slices.Equal(s.PendingCleanup()[7], pending) {
			t.Fatalf("%s: failed save changed state", op.name)
		}
		s.Path = path
		if err := op.save(7, op.mid); err != nil {
			t.Fatal(err)
		}
		disk := NewStateStore(path, "")
		if err := disk.Load(); err != nil {
			t.Fatal(err)
		}
		if disk.Console()[7] != s.Console()[7] || !slices.Equal(disk.PendingCleanup()[7], s.PendingCleanup()[7]) {
			t.Fatalf("%s: retry did not persist", op.name)
		}
	}
}
