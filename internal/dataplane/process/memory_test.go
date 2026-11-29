package process

import (
	"testing"
	"time"
)

func TestRSSSampling(t *testing.T) {
	dir := t.TempDir()
	var seen []MemorySample
	inst := testInstance(t, dir, func(c *Config) {
		c.LowMemWarnBytes = 1024 // 1KB: any live process exceeds it
		c.OnMemorySample = func(s MemorySample) { seen = append(seen, s) }
	})
	startTestInstance(t, inst)
	sample, err := inst.RecordSample()
	if err != nil {
		t.Fatalf("RecordSample: %v", err)
	}
	if sample.RSSBytes <= 0 {
		t.Fatalf("RSS should be positive, got %d", sample.RSSBytes)
	}
	if sample.PID != inst.PID() {
		t.Fatalf("sample PID %d != instance PID %d", sample.PID, inst.PID())
	}
	if !sample.ExceedsWarn {
		t.Fatalf("stub RSS %d should exceed the 1KB warn threshold", sample.RSSBytes)
	}
	if len(seen) != 1 {
		t.Fatalf("OnMemorySample should have been called once, got %d", len(seen))
	}
	report := inst.MemoryReport()
	if report.LastRSS != sample.RSSBytes || report.PeakRSS != sample.RSSBytes {
		t.Fatalf("report last/peak = %d/%d, want %d", report.LastRSS, report.PeakRSS, sample.RSSBytes)
	}
	if len(report.Samples) != 1 {
		t.Fatalf("report samples = %d, want 1", len(report.Samples))
	}
	// A second sample keeps history and peak monotonic.
	time.Sleep(10 * time.Millisecond)
	if _, err := inst.RecordSample(); err != nil {
		t.Fatalf("second RecordSample: %v", err)
	}
	if len(inst.MemorySamples()) != 2 {
		t.Fatalf("history = %d samples, want 2", len(inst.MemorySamples()))
	}
}

func TestRSSSamplingWhenStoppedErrors(t *testing.T) {
	dir := t.TempDir()
	inst := testInstance(t, dir, nil)
	if _, err := inst.SampleRSS(); err == nil {
		t.Fatalf("SampleRSS on a stopped instance should fail")
	}
	if _, err := inst.RecordSample(); err == nil {
		t.Fatalf("RecordSample on a stopped instance should fail")
	}
}
