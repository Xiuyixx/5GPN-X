package netquality

import "testing"

func TestWindow(t *testing.T) {
	var w Window
	for i := 1; i <= 100; i++ {
		w.Record(true, int64(i))
	}
	w.Record(false, 10000)
	if s := w.Summary(); s.Total != 101 || s.Mean != 50 || s.P95 != 95 || s.Failed != 1 {
		t.Fatal(s)
	}
	for i := 0; i < Samples; i++ {
		w.Record(false, 10)
	}
	if s := w.Summary(); s.Total != Samples || s.Failed != Samples || s.Mean != 0 || s.P95 != 0 {
		t.Fatal(s)
	}
}
