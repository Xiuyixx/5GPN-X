package manage

import "testing"

func TestExitStoreLoadExit(t *testing.T) {
	s, _ := newTestStore(t)
	if _, err := s.AddExitURI("jp1", testSSURI); err != nil {
		t.Fatal(err)
	}
	exit, err := s.LoadExit("jp1")
	if err != nil {
		t.Fatalf("LoadExit = %v", err)
	}
	if exit.Name != "jp1" || exit.Server != "10.0.0.1" || exit.Port != 8388 {
		t.Errorf("LoadExit = %+v", exit)
	}
	if _, err := s.LoadExit("missing"); err == nil {
		t.Error("LoadExit(missing) should fail")
	}
}
