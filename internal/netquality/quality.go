// Package netquality holds bounded passive metrics shared by gateway and Bot.
package netquality

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const Interval = 10 * time.Second
const FileName = "network-quality.json"
const Samples = 512

type Window struct {
	mu          sync.Mutex
	values      [Samples]int64 // -1 for failure; successful durations in ms
	next, count int
}

func (w *Window) Record(ok bool, ms int64) {
	if !ok {
		ms = -1
	}
	w.mu.Lock()
	w.values[w.next] = ms
	w.next = (w.next + 1) % Samples
	w.count = min(Samples, w.count+1)
	w.mu.Unlock()
}

type Summary struct {
	Total, Failed int
	Mean, P95     int64
}

func (w *Window) Summary() Summary {
	w.mu.Lock()
	data := w.values
	n := w.count
	w.mu.Unlock()
	return summarize(data[:n])
}

func summarize(data []int64) Summary {
	out := Summary{Total: len(data)}
	ok := data[:0]
	for _, v := range data {
		if v < 0 {
			out.Failed++
			continue
		}
		ok = append(ok, v)
		out.Mean += v
	}
	if len(ok) > 0 {
		sort.Slice(ok, func(i, j int) bool { return ok[i] < ok[j] })
		out.Mean /= int64(len(ok))
		out.P95 = ok[(95*len(ok)-1)/100]
	}
	return out
}

type Snapshot struct {
	At                               time.Time
	TCP, DNS                         Summary
	Breakdown                        *Breakdown `json:",omitempty"`
	Active, Capacity                 int
	DNSOn                            bool
	Hits, Misses                     uint64
	QUICOn                           bool
	Sessions                         int64
	Limit                            int
	DialErrors, OverLimit, Truncated uint64
	Exit                             string
	Registered, IPv6                 bool
}

func (s Snapshot) Write(path string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".quality-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(s)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
