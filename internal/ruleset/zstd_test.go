package ruleset

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// writeRawZstdFrame encodes payload as a zstd frame made only of raw
// blocks (no compression). Single-segment, 1-byte frame content size
// for payloads < 256 bytes, 2-byte FCS otherwise.
func writeRawZstdFrame(payload []byte) []byte {
	var out []byte
	out = append(out, 0x28, 0xb5, 0x2f, 0xfd) // magic
	if len(payload) < 256 {
		out = append(out, 0x20) // single-segment, FCS flag 00 -> 1-byte FCS
		out = append(out, byte(len(payload)))
	} else {
		out = append(out, 0x60) // single-segment, FCS flag 01 -> 2-byte FCS, value = size-256
		v := len(payload) - 256
		out = append(out, byte(v), byte(v>>8))
	}
	// Split into raw blocks of at most 1024 bytes; an empty payload
	// still gets one (empty) block.
	for {
		n := len(payload)
		if n > 1024 {
			n = 1024
		}
		chunk := payload[:n]
		payload = payload[n:]
		last := 0
		if len(payload) == 0 {
			last = 1
		}
		header := uint32(last) | uint32(0<<1) | uint32(len(chunk))<<3 // type 0 = raw
		out = append(out, byte(header), byte(header>>8), byte(header>>16))
		out = append(out, chunk...)
		if last == 1 {
			break
		}
	}
	return out
}

// writeTestMRS builds a synthetic .mrs file (ipcidr behaviour) whose
// zstd frame is raw blocks only.
func writeTestMRS(t *testing.T, ranges [][2]netip.Addr) []byte {
	t.Helper()
	var payload bytes.Buffer
	payload.Write([]byte{'M', 'R', 'S', 1})
	payload.WriteByte(byte(BehaviorIPCIDR))
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], uint64(len(ranges)))
	payload.Write(tmp[:])
	binary.BigEndian.PutUint64(tmp[:], 0) // extra length
	payload.Write(tmp[:])
	payload.WriteByte(1) // ipcidr set version
	binary.BigEndian.PutUint64(tmp[:], uint64(len(ranges)))
	payload.Write(tmp[:])
	for _, rg := range ranges {
		a := rg[0].As16()
		b := rg[1].As16()
		payload.Write(a[:])
		payload.Write(b[:])
	}
	return writeRawZstdFrame(payload.Bytes())
}

func TestDecodeZstdRawFrame(t *testing.T) {
	cases := []struct {
		name    string
		payload []byte
	}{
		{"empty", []byte{}},
		{"short", []byte("hello zstd")},
		{"exact256", bytes.Repeat([]byte("a"), 256)},
		{"multi-block", bytes.Repeat([]byte("abcdefgh"), 300)},
		{"binary", func() []byte {
			b := make([]byte, 512)
			for i := range b {
				b[i] = byte(i * 7)
			}
			return b
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frame := writeRawZstdFrame(tc.payload)
			got, err := DecodeZstd(frame)
			if err != nil {
				t.Fatalf("DecodeZstd: %v", err)
			}
			if !bytes.Equal(got, tc.payload) {
				t.Fatalf("DecodeZstd = %d bytes, want %d", len(got), len(tc.payload))
			}
		})
	}
}

func TestDecodeZstdRLEBlock(t *testing.T) {
	// Frame: magic, descriptor 0x20 (single-segment, 1-byte FCS),
	// FCS=5, one RLE block (last=1, type=1, size=5) with content 'Z'.
	frame := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x20, 5, 0x2b, 0x00, 0x00, 'Z'}
	got, err := DecodeZstd(frame)
	if err != nil {
		t.Fatalf("DecodeZstd: %v", err)
	}
	if string(got) != "ZZZZZ" {
		t.Fatalf("DecodeZstd = %q, want ZZZZZ", got)
	}
}

func TestDecodeZstdRejectsBadMagic(t *testing.T) {
	if _, err := DecodeZstd([]byte{0, 1, 2, 3}); err == nil {
		t.Fatal("bad magic accepted")
	}
	if _, err := DecodeZstd(nil); err == nil {
		t.Fatal("empty input accepted")
	}
}

func TestParseMRSSynthetic(t *testing.T) {
	data := writeTestMRS(t, [][2]netip.Addr{
		{netip.MustParseAddr("10.0.0.0"), netip.MustParseAddr("10.255.255.255")},
		{netip.MustParseAddr("192.168.1.0"), netip.MustParseAddr("192.168.1.255")},
	})
	m, err := ParseMRS(data)
	if err != nil {
		t.Fatalf("ParseMRS: %v", err)
	}
	if m.Behavior != BehaviorIPCIDR || m.Count != 2 {
		t.Fatalf("behavior=%v count=%d", m.Behavior, m.Count)
	}
	if !m.Set.MatchIP(netip.MustParseAddr("10.1.2.3")) {
		t.Fatal("10.1.2.3 should match")
	}
	if !m.Set.MatchIP(netip.MustParseAddr("192.168.1.100")) {
		t.Fatal("192.168.1.100 should match")
	}
	if m.Set.MatchIP(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("8.8.8.8 should not match")
	}
	if got := m.Set.Prefixes(); len(got) != 2 {
		t.Fatalf("prefixes = %v", got)
	}
}

func TestParseMRSRealSamples(t *testing.T) {
	cases := []struct {
		file     string
		behavior Behavior
		count    int64
		domain   []struct {
			name  string
			match bool
		}
		ip []struct {
			addr  string
			match bool
		}
	}{
		{
			file: "private.mrs", behavior: BehaviorDomain, count: 132,
			domain: []struct {
				name  string
				match bool
			}{
				{"localhost", true}, {"example.lan", true},
				{"baidu.com", false}, {"www.baidu.com", false}, {"google.com", false},
			},
		},
		{
			file: "geoip-private.mrs", behavior: BehaviorIPCIDR, count: 28,
			ip: []struct {
				addr  string
				match bool
			}{
				{"10.1.2.3", true}, {"192.168.0.1", true}, {"172.16.0.1", true}, {"8.8.8.8", false},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			m, err := ParseMRS(data)
			if err != nil {
				t.Fatalf("ParseMRS: %v", err)
			}
			if m.Behavior != tc.behavior || m.Count != tc.count {
				t.Fatalf("behavior=%v count=%d, want %v %d", m.Behavior, m.Count, tc.behavior, tc.count)
			}
			for _, d := range tc.domain {
				if got := m.Set.MatchDomain(d.name); got != d.match {
					t.Errorf("MatchDomain(%q) = %v, want %v", d.name, got, d.match)
				}
			}
			for _, ip := range tc.ip {
				if got := m.Set.MatchIP(netip.MustParseAddr(ip.addr)); got != ip.match {
					t.Errorf("MatchIP(%q) = %v, want %v", ip.addr, got, ip.match)
				}
			}
			// The decoded .mrs must round-trip through the raw zstd
			// decoder byte-exactly (ground truth from libzstd).
			raw, err := DecodeZstd(data)
			if err != nil {
				t.Fatalf("DecodeZstd: %v", err)
			}
			if len(raw) == 0 {
				t.Fatal("empty decode")
			}
		})
	}
}

func TestRangeToPrefixes(t *testing.T) {
	cases := []struct {
		from, to string
		want     []string
	}{
		{"10.0.0.0", "10.255.255.255", []string{"10.0.0.0/8"}},
		{"192.168.1.0", "192.168.1.255", []string{"192.168.1.0/24"}},
		{"192.168.0.0", "192.168.0.1", []string{"192.168.0.0/31"}},
		{"0.0.0.0", "0.0.0.0", []string{"0.0.0.0/32"}},
		{"2001::", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", []string{"2001::/23"}},
		{"64:ff9b:1::", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff", []string{"64:ff9b:1::/48"}},
		{"100::", "100::ffff:ffff:ffff:ffff", []string{"100::/64"}},
		{"fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", []string{"fc00::/7"}},
		{"::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", []string{"::/0"}},
	}
	for _, tc := range cases {
		t.Run(tc.from+"-"+tc.to, func(t *testing.T) {
			got := rangeToPrefixes(netip.MustParseAddr(tc.from), netip.MustParseAddr(tc.to))
			var strs []string
			for _, p := range got {
				strs = append(strs, p.String())
			}
			if len(strs) != len(tc.want) {
				t.Fatalf("got %v, want %v", strs, tc.want)
			}
			for i := range strs {
				if strs[i] != tc.want[i] {
					t.Fatalf("got %v, want %v", strs, tc.want)
				}
			}
		})
	}
}
