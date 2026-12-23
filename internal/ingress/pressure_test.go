package ingress

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// rssBytes reads the process RSS from /proc/self/statm (field 2,
// resident pages). Zero on error / non-Linux.
func rssBytes() uint64 {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	return pages * uint64(os.Getpagesize())
}

func memSnapshot() (heap, rss uint64) {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc, rssBytes()
}

// BenchmarkGateway1024TCP holds N concurrent TCP connections
// through the gateway (TLS ClientHello + payload, echo backend)
// and reports the heap/RSS delta. It exists to ground the
// systemd MemoryMax value (P7): run it with
// `go test -bench Gateway1024TCP -benchtime=1x -run=^$` and record
// the numbers in notes/P7_NOTES.md. It asserts nothing about absolute
// memory — the sandbox and the server differ — it only reports.
//
// N comes from FGPN_PRESSURE_N (default 800): the sandbox fd
// limit is 4096 and one relay costs ~4 fds in this single test
// process (client + gateway×2 + echo backend), so 1024 does not
// fit in-process here. Measure at 512 and 800 and extrapolate
// the per-connection slope to 1024; the server runs with
// LimitNOFILE=65535 (P7 systemd hardening), so 1024 fits there.
func BenchmarkGateway1024TCP(b *testing.B) {
	backend := echoBackend(b)
	dialer := &fakeDialer{backend: backend.Addr().String()}
	g := startGateway(b, GatewayConfig{
		TLSListen: "127.0.0.1:0",
		Direct:    dialer,
		Policy:    directPolicy(),
	})
	hello := buildClientHello(b, "example.com")

	heap0, rss0 := memSnapshot()
	n := 800
	if v := os.Getenv("FGPN_PRESSURE_N"); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed > 0 {
			n = parsed
		}
	}
	conns := make([]net.Conn, 0, n)
	for i := 0; i < n; i++ {
		conn, err := net.Dial("tcp", g.TLSAddr())
		if err != nil {
			b.Fatalf("dial %d: %v", i, err)
		}
		payload := append(append([]byte(nil), hello...), []byte("ping")...)
		if _, err := conn.Write(payload); err != nil {
			b.Fatalf("write %d: %v", i, err)
		}
		conns = append(conns, conn)
	}
	// Let every relay establish and the echo return.
	time.Sleep(2 * time.Second)
	heap1, rss1 := memSnapshot()
	b.ReportMetric(float64(heap1-heap0)/1024/1024, "heap-delta-MB")
	b.ReportMetric(float64(rss1-rss0)/1024/1024, "rss-delta-MB")
	b.Logf("%d TCP conns: heap %d -> %d MB (delta %.1f MB), RSS %d -> %d MB (delta %.1f MB)",
		n, heap0/1024/1024, heap1/1024/1024, float64(heap1-heap0)/1024/1024,
		rss0/1024/1024, rss1/1024/1024, float64(rss1-rss0)/1024/1024)
	for _, conn := range conns {
		conn.Close()
	}
	time.Sleep(500 * time.Millisecond)
	heap2, rss2 := memSnapshot()
	b.Logf("after close: heap %d MB, RSS %d MB (baseline heap %d MB, RSS %d MB)",
		heap2/1024/1024, rss2/1024/1024, heap0/1024/1024, rss0/1024/1024)
	fmt.Fprintf(os.Stderr, "pressure: n=%d heap-delta=%.1fMB rss-delta=%.1fMB\n",
		n, float64(heap1-heap0)/1024/1024, float64(rss1-rss0)/1024/1024)
}

// BenchmarkRelayTCPBuffer isolates one relay direction over an established
// TCP socket. Keep activityReader on both paths, as in the idle watchdog.
func BenchmarkRelayTCPBuffer(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	dst, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer dst.Close()
	peer, err := ln.Accept()
	if err != nil {
		b.Fatal(err)
	}
	defer peer.Close()
	go io.Copy(io.Discard, peer)
	data := make([]byte, 32<<10)
	for _, tc := range []struct {
		name   string
		pooled bool
	}{
		{"TCPReaderFrom", false},
		{"Pooled", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var last atomic.Int64
			var r bytes.Reader
			src := &activityReader{r: &r, last: &last}
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			for i := 0; i < b.N; i++ {
				r.Reset(data)
				buf := relayBufPool.Get().(*[]byte)
				var w io.Writer = dst
				if tc.pooled {
					w = relayWriter{dst}
				}
				n, err := io.CopyBuffer(w, src, *buf)
				relayBufPool.Put(buf)
				if err != nil || n != int64(len(data)) {
					b.Fatalf("copied %d: %v", n, err)
				}
			}
		})
	}
}

// Keep all sessions open across repeated exchanges, then send a final burst
// and FIN before reading it back. The reverse copy must drain through EOF.
func TestGatewayConcurrentLongLivedHalfClose(t *testing.T) {
	const sessions, rounds = 32, 16
	backend := echoBackend(t)
	var successes, elapsed atomic.Int64
	g := startObservedGateway(t, GatewayConfig{
		TLSListen: "127.0.0.1:0",
		Direct:    &fakeDialer{backend: backend.Addr().String()},
		Policy:    directPolicy(),
	}, func(ok bool, ms int64) {
		if ok {
			successes.Add(1)
		}
		elapsed.Add(ms)
	})
	hello := buildClientHello(t, "example.com")
	var clients []*net.TCPConn
	for i := 0; i < sessions; i++ {
		c, err := net.DialTimeout("tcp", g.TLSAddr(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(hello); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(hello))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, hello) {
			t.Fatalf("hello %d: %v, equal=%v", i, err, bytes.Equal(got, hello))
		}
		clients = append(clients, c.(*net.TCPConn))
	}
	var wg sync.WaitGroup
	for i, c := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload := bytes.Repeat([]byte{byte(i)}, 64<<10)
			got := make([]byte, len(payload))
			for round := 0; round < rounds; round++ {
				payload[0] = byte(round)
				if _, err := c.Write(payload); err != nil {
					t.Errorf("session %d write: %v", i, err)
					return
				}
				if round == rounds-1 {
					if err := c.CloseWrite(); err != nil {
						t.Errorf("session %d FIN: %v", i, err)
						return
					}
				}
				if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, payload) {
					t.Errorf("session %d round %d: corrupted or incomplete echo: %v", i, round, err)
					return
				}
			}
			if n, err := c.Read(got); n != 0 || err != io.EOF {
				t.Errorf("session %d: expected EOF, got %d, %v", i, n, err)
			}
		}()
	}
	wg.Wait()
	if s := g.Snapshot(); s.Relayed != sessions || successes.Load() != sessions || elapsed.Load() != s.DialMsTotal {
		t.Fatalf("snapshot=%+v, observed %d successes, %d ms", s, successes.Load(), elapsed.Load())
	}
}
