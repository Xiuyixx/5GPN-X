package ingress

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

func TestPeekHostTLS(t *testing.T) {
	hello := buildClientHello(t, "api.example.test")
	br := bufio.NewReader(bytes.NewReader(hello))
	got, err := peekHost(br, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != "api.example.test" || got.Port != 443 || !got.TLS {
		t.Fatalf("peeked=%+v, want host api.example.test port 443 TLS", got)
	}
	if !bytes.Equal(got.Head, hello) {
		t.Fatal("Head is not the full ClientHello record")
	}
	// Peek must not consume: the whole record is still buffered.
	if br.Buffered() != len(hello) {
		t.Fatalf("Buffered=%d after peek, want %d (peek consumed bytes)", br.Buffered(), len(hello))
	}
}

func TestPeekHostTLSNoSNI(t *testing.T) {
	// A ClientHello with an empty extensions block: no SNI.
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0)                // session id length
	body = append(body, 0, 2, 0x13, 0x01) // one cipher suite
	body = append(body, 1, 0)             // one compression method
	body = append(body, 0, 0)             // extensions length 0
	hello := append([]byte{1, 0, 0, byte(len(body))}, body...)
	record := []byte{0x16, 0x03, 0x01, byte(len(hello) >> 8), byte(len(hello))}
	record = append(record, hello...)
	br := bufio.NewReader(bytes.NewReader(record))
	if _, err := peekHost(br, true); err == nil {
		t.Fatal("ClientHello without SNI was accepted")
	}
}

func TestPeekHostHTTP(t *testing.T) {
	req := "GET /index HTTP/1.1\r\nHost: Example.COM:8080\r\nX-Test: 1\r\n\r\nbody-bytes"
	br := bufio.NewReader(strings.NewReader(req))
	got, err := peekHost(br, false)
	if err != nil {
		t.Fatal(err)
	}
	// Host port is dropped: the port comes from the protocol only.
	if got.Host != "example.com" || got.Port != 80 || got.TLS {
		t.Fatalf("peeked=%+v, want host example.com port 80 plain", got)
	}
	wantHead := "GET /index HTTP/1.1\r\nHost: Example.COM:8080\r\nX-Test: 1\r\n\r\n"
	if string(got.Head) != wantHead {
		t.Fatalf("Head=%q, want %q", got.Head, wantHead)
	}
	if br.Buffered() != len(req) {
		t.Fatalf("Buffered=%d after peek, want %d (peek consumed bytes)", br.Buffered(), len(req))
	}
}

func TestPeekHostHTTPHostPortInjection(t *testing.T) {
	// Host: 127.0.0.1:9095 must not yield port 9095 anywhere.
	req := "GET / HTTP/1.1\r\nHost: 127.0.0.1:9095\r\n\r\n"
	br := bufio.NewReader(strings.NewReader(req))
	got, err := peekHost(br, false)
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != "127.0.0.1" || got.Port != 80 {
		t.Fatalf("peeked=%+v, want host 127.0.0.1 port 80 (Host port ignored)", got)
	}
}

func TestPeekHostHTTPMissingHost(t *testing.T) {
	req := "GET / HTTP/1.1\r\nX-No-Host: 1\r\n\r\n"
	br := bufio.NewReader(strings.NewReader(req))
	if _, err := peekHost(br, false); err == nil {
		t.Fatal("HTTP request without Host was accepted")
	}
}

func TestPeekHostNoiseFailsFast(t *testing.T) {
	// WhatsApp Noise handshake head: must fail sniffing (hint
	// fallback), not be mistaken for HTTP.
	for _, prefix := range []string{"\x45\x44\x00\x01xxxx", "\x57\x41\x06\x03xxxx"} {
		br := bufio.NewReader(strings.NewReader(prefix))
		if _, err := peekHost(br, false); err == nil {
			t.Fatalf("Noise prefix %q was accepted as HTTP/TLS", prefix[:4])
		}
	}
}

func TestPeekHostACME(t *testing.T) {
	req := "GET /.well-known/acme-challenge/abcDEF-123_456 HTTP/1.1\r\nHost: example.com\r\n\r\n"
	br := bufio.NewReader(strings.NewReader(req))
	got, err := peekHost(br, false)
	if err != nil {
		t.Fatal(err)
	}
	if got.ACMEToken != "abcDEF-123_456" || got.Port != 80 {
		t.Fatalf("peeked=%+v, want ACME token abcDEF-123_456 on port 80", got)
	}
	if got.Host != "" {
		t.Fatalf("ACME peek set Host=%q, want empty (answered, not routed)", got.Host)
	}
}

func TestPeekHostEmpty(t *testing.T) {
	br := bufio.NewReader(strings.NewReader(""))
	if _, err := peekHost(br, false); err == nil {
		t.Fatal("empty input was accepted")
	}
}

// buildClientHelloWithTrailingExt is buildClientHello plus a dummy
// trailing extension, so the record can be cut after the SNI
// extension while still declaring more bytes.
func buildClientHelloWithTrailingExt(t *testing.T, host string) []byte {
	t.Helper()
	sni := append([]byte{0, byte(len(host) + 3), 0, 0, byte(len(host))}, host...)
	sniExt := append([]byte{0, 0, 0, byte(len(sni))}, sni...)
	dummyExt := []byte{0x00, 0x10, 0, 4, 1, 2, 3, 4}
	exts := append(append([]byte(nil), sniExt...), dummyExt...)
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0, 0, byte(len(exts)))
	body = append(body, exts...)
	hello := append([]byte{1, 0, 0, byte(len(body))}, body...)
	record := []byte{0x16, 0x03, 0x01, byte(len(hello) >> 8), byte(len(hello))}
	return append(record, hello...)
}

func TestPeekTLSDegradedSplitRecord(t *testing.T) {
	// D2 (5gpn-next peekSNI): a ClientHello split across TCP
	// segments must not fail outright when the SNI extension
	// already arrived. Deliver everything except the last 4
	// bytes of the trailing dummy extension.
	full := buildClientHelloWithTrailingExt(t, "split.example.test")
	truncated := full[:len(full)-4]
	br := bufio.NewReader(bytes.NewReader(truncated))
	got, err := peekHost(br, true)
	if err != nil {
		t.Fatalf("split ClientHello: %v", err)
	}
	if got.Host != "split.example.test" || got.Port != 443 || !got.TLS {
		t.Fatalf("peeked=%+v, want host split.example.test port 443 TLS", got)
	}
	// Head is the buffered prefix only; the relay replays it and
	// reads the rest through the same reader.
	if !bytes.Equal(got.Head, truncated) {
		t.Fatalf("Head=%d bytes, want the %d buffered bytes", len(got.Head), len(truncated))
	}
}

func TestPeekTLSIncompleteBelowMinimumStillFails(t *testing.T) {
	// Fewer than 45 buffered bytes cannot hold a ClientHello
	// through SNI: the degraded path must still fail.
	full := buildClientHelloWithTrailingExt(t, "split.example.test")
	br := bufio.NewReader(bytes.NewReader(full[:30]))
	if _, err := peekHost(br, true); err == nil {
		t.Fatal("30-byte TLS prefix was accepted")
	}
}

func TestClientHelloSNIToleratesTruncation(t *testing.T) {
	full := buildClientHelloWithTrailingExt(t, "split.example.test")
	// Cut mid-dummy-extension: SNI is whole, the record is not.
	if host, ok := ClientHelloSNI(full[:len(full)-4]); !ok || host != "split.example.test" {
		t.Fatalf("ClientHelloSNI(truncated)=%q,%v, want split.example.test,true", host, ok)
	}
	// Cut inside the SNI extension itself: must fail, not panic
	// or return a partial name.
	if _, ok := ClientHelloSNI(full[:len(full)-20]); ok {
		t.Fatal("ClientHelloSNI accepted a record cut inside SNI")
	}
}

// F7-03: a peer that closes before the header terminator arrives
// still yields its Host when the Host line already arrived.
func TestPeekHTTPRescuesHostFromPartialHeaders(t *testing.T) {
	req := "GET / HTTP/1.1\r\nHost: partial.example.test\r\nX-A: 1\r\n"
	br := bufio.NewReader(strings.NewReader(req))
	got, err := peekHost(br, false)
	if err != nil {
		t.Fatalf("partial headers: %v", err)
	}
	if got.Host != "partial.example.test" || got.Port != 80 {
		t.Fatalf("peeked=%+v, want host partial.example.test port 80", got)
	}
}

// F7-06: a leading blank line before the request line is ignored
// (RFC 9112 §2.2).
func TestPeekHTTPLeadingBlankLine(t *testing.T) {
	req := "\r\nGET / HTTP/1.1\r\nHost: blank.example.test\r\n\r\n"
	br := bufio.NewReader(strings.NewReader(req))
	got, err := peekHost(br, false)
	if err != nil {
		t.Fatalf("leading blank line: %v", err)
	}
	if got.Host != "blank.example.test" {
		t.Fatalf("peeked=%+v, want host blank.example.test", got)
	}
}

// F7-04: the parser follows the listening port, not the first
// byte — TLS on :80 and HTTP on :443 both fail to sniff.
func TestPeekHostFollowsListeningPort(t *testing.T) {
	hello := buildClientHello(t, "api.example.test")
	br := bufio.NewReader(bytes.NewReader(hello))
	if _, err := peekHost(br, false); err == nil {
		t.Fatal("TLS ClientHello on the :80 parser was accepted")
	}
	req := "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"
	br = bufio.NewReader(strings.NewReader(req))
	if _, err := peekHost(br, true); err == nil {
		t.Fatal("plain HTTP on the :443 parser was accepted")
	}
}
