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

func TestDialsSingleWindow(t *testing.T) {
	var d Dials
	for i := 0; i < Samples; i++ {
		d.Record("DIRECT", "public", "timeout", 1000)
	}
	d.Record("hk", "client", "ok", 51)
	d.Record("hk", "client", "recently-dead", 0)
	d.Record("jp", "other", "bridge", 0)
	a, b := d.Snapshot()
	if a.Total != Samples || a.Failed != Samples-1 || b.Attempted.Total != Samples-1 || b.Routes["hk"].Total != 1 || b.Routes["hk"].Failed != 0 || b.Routes["jp"].Failed != 1 || b.Sources["client"].Failed != 1 || b.Reasons["timeout"] != Samples-3 || b.Reasons["recently-dead"] != 1 {
		t.Fatal(a, b)
	}
}
