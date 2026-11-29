package ingress

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
)

// peekHost sniffs the target hostname out of the first bytes of a
// client connection without consuming them (bufio.Reader.Peek +
// pooled readers; the peeked bytes are replayed to the upstream
// connection by the caller).
//
//   - TLS (first byte 0x16): parse the ClientHello server_name
//     extension via ClientHelloSNI; port is 443.
//   - HTTP (first byte an ASCII letter): parse the request line and
//     the Host header; port is 80. A port in the Host header is
//     dropped — the port comes only from the protocol, so
//     `Host: 127.0.0.1:9095` cannot borrow the gateway to reach an
//     arbitrary port.
//   - Anything else (e.g. WhatsApp Noise, first bytes `ED`/`WA`):
//     sniffing fails and the caller falls back to the hint table.
//
// A GET to /.well-known/acme-challenge/<token> on the HTTP listener
// is reported via ACMEToken so the gateway can answer the ACME
// http-01 challenge itself (renewal without stopping the service);
// the token is only meaningful on port 80.
//
// Head is the exact peeked prefix the caller must forward upstream
// before relaying the rest of the connection through the same reader:
// the full TLS record for TLS, the complete request headers for HTTP.
type Peeked struct {
	Host      string
	Port      int
	TLS       bool
	ACMEToken string
	Head      []byte
}

const (
	// maxPeekHeader is the largest HTTP header block peeked for.
	// The pooled reader is sized to hold it.
	maxPeekHeader = 32768
	// maxTLSRecord is the largest TLS record accepted (TLS caps
	// records at 2^14 bytes; anything larger is not a ClientHello).
	maxTLSRecord = 16384
)

// readerPool pools 32KB bufio readers: one per accepted connection,
// returned after the connection is relayed. Pooling avoids a 32KB
// allocation per connection while keeping Peek large enough for a
// full ClientHello record.
var readerPool = sync.Pool{
	New: func() any { return bufio.NewReaderSize(nil, maxPeekHeader) },
}

func getReader(conn net.Conn) *bufio.Reader {
	br := readerPool.Get().(*bufio.Reader)
	br.Reset(conn)
	return br
}

func putReader(br *bufio.Reader) {
	br.Reset(nil)
	readerPool.Put(br)
}

// peekHost sniffs br. It blocks only until the bytes it needs arrive
// (or the caller's read deadline fires); it never consumes a byte.
//
// F7-04 (5gpn-next peekHost(br, isTLS)): the parser is chosen by
// the listening port, not by the first byte — :443 only parses TLS
// ClientHello SNI, :80 only parses the HTTP Host header. A TLS
// ClientHello on :80 or plain HTTP on :443 is a sniff failure
// (hint fallback), not a cross-port dial. The first byte is only
// an internal check inside each parser.
func peekHost(br *bufio.Reader, isTLS bool) (Peeked, error) {
	if isTLS {
		return peekTLS(br)
	}
	return peekHTTP(br)
}

func peekTLS(br *bufio.Reader) (Peeked, error) {
	head5, err := br.Peek(5)
	if err != nil {
		return Peeked{}, fmt.Errorf("peek TLS record header: %w", err)
	}
	if head5[0] != 0x16 {
		return Peeked{}, fmt.Errorf("not a TLS record")
	}
	length := int(head5[3])<<8 | int(head5[4])
	if length < 4 || length > maxTLSRecord {
		return Peeked{}, fmt.Errorf("TLS record length %d out of range", length)
	}
	record, err := br.Peek(5 + length)
	if err != nil {
		// D2 (5gpn-next peekSNI): the record may arrive split
		// across TCP segments, so a full-record peek can fail
		// while the SNI extension is already buffered. Fall
		// back to whatever is buffered (>= 45 bytes holds a
		// minimal ClientHello through the SNI extension in
		// practice); ClientHelloSNI tolerates the truncation.
		// Head is the buffered prefix only — the relay replays
		// it and then reads the rest through the same reader,
		// so no byte is lost or duplicated.
		if n := br.Buffered(); n >= 45 {
			if buf, err2 := br.Peek(n); err2 == nil {
				record = buf
			}
		}
		if record == nil {
			return Peeked{}, fmt.Errorf("peek TLS record: %w", err)
		}
	}
	host, ok := ClientHelloSNI(record)
	if !ok {
		return Peeked{}, fmt.Errorf("ClientHello has no SNI")
	}
	host, err = normalizeSniffedHost(host)
	if err != nil {
		return Peeked{}, err
	}
	return Peeked{Host: host, Port: 443, TLS: true, Head: append([]byte(nil), record...)}, nil
}

// peekHTTP peeks until the header terminator is buffered, then parses
// the request line and Host header out of the peeked bytes. It grows
// the peek one byte at a time (Peek(n) would block until n bytes
// arrive even when the headers are already complete).
func peekHTTP(br *bufio.Reader) (Peeked, error) {
	var head []byte
	for {
		if idx := bytes.Index(head, []byte("\r\n\r\n")); idx >= 0 {
			head = head[:idx+4]
			break
		}
		if idx := bytes.Index(head, []byte("\n\n")); idx >= 0 {
			head = head[:idx+2]
			break
		}
		if len(head) >= maxPeekHeader {
			// F7-03: headers over the cap — rescue a Host from
			// what already arrived before giving up.
			if p, err := parseBufferedHead(br); err == nil {
				return p, nil
			}
			return Peeked{}, fmt.Errorf("HTTP headers exceed %d bytes", maxPeekHeader)
		}
		// Peek one more buffered byte; this blocks only for a single
		// byte (or the read deadline), never for a full buffer.
		next, err := br.Peek(len(head) + 1)
		if err != nil {
			// F7-03: the peer closed / the read timed out before
			// the header terminator arrived — the Host line
			// usually arrives first, so try the buffered bytes
			// before failing (5gpn-next peekHTTPHost does the
			// same with hostFromHeaderText).
			if p, err2 := parseBufferedHead(br); err2 == nil {
				return p, nil
			}
			return Peeked{}, fmt.Errorf("peek HTTP headers: %w", err)
		}
		// F7-07: append just the new byte — the old code copied
		// the whole head on every iteration (O(n^2) for a 32KB
		// header). Peek's slice is the reader's buffer; only
		// the byte value is copied.
		head = append(head, next[len(head)])
	}
	return parseHTTPHead(head)
}

// parseBufferedHead tries to parse a Host out of the bytes already
// buffered in br (a partial header block). It reports an error when
// nothing is buffered or no Host is in it yet.
func parseBufferedHead(br *bufio.Reader) (Peeked, error) {
	n := br.Buffered()
	if n == 0 {
		return Peeked{}, fmt.Errorf("no buffered HTTP headers")
	}
	buf, err := br.Peek(n)
	if err != nil {
		return Peeked{}, err
	}
	return parseHTTPHead(buf)
}

func parseHTTPHead(head []byte) (Peeked, error) {
	lines := strings.Split(string(head), "\n")
	// F7-06: RFC 9112 §2.2 — a server ignores at least one empty
	// line before the request line; a leading blank line must
	// not fail the whole connection.
	i := 0
	for i < len(lines) && strings.TrimRight(lines[i], "\r") == "" {
		i++
	}
	if i >= len(lines) {
		return Peeked{}, fmt.Errorf("empty HTTP request")
	}
	requestLine := strings.TrimRight(lines[i], "\r")
	parts := strings.Fields(requestLine)
	if len(parts) < 2 {
		return Peeked{}, fmt.Errorf("malformed HTTP request line %q", requestLine)
	}
	method, path := parts[0], parts[1]
	var hostHeader string
	for _, line := range lines[i+1:] {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		if key, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(key), "Host") {
			hostHeader = strings.TrimSpace(value)
			break
		}
	}
	// ACME http-01 answers before any Host is needed.
	if method == "GET" {
		if token, ok := acmeToken(path); ok {
			return Peeked{Port: 80, ACMEToken: token, Head: append([]byte(nil), head...)}, nil
		}
	}
	if hostHeader == "" {
		return Peeked{}, fmt.Errorf("HTTP request has no Host header")
	}
	host := hostHeader
	if h, _, err := net.SplitHostPort(hostHeader); err == nil {
		host = h // drop any :port; the port comes from the protocol
	}
	host, err := normalizeSniffedHost(host)
	if err != nil {
		return Peeked{}, err
	}
	return Peeked{Host: host, Port: 80, Head: append([]byte(nil), head...)}, nil
}

// acmeToken extracts the token from an ACME http-01 challenge path,
// or reports it is not one.
func acmeToken(path string) (string, bool) {
	const prefix = "/.well-known/acme-challenge/"
	if !strings.HasPrefix(path, prefix) {
		return "", false
	}
	token := strings.TrimPrefix(path, prefix)
	if token == "" || strings.Contains(token, "/") || strings.Contains(token, "?") {
		return "", false
	}
	for _, r := range token {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return "", false
		}
	}
	return token, true
}

// normalizeSniffedHost validates and normalises a sniffed hostname:
// lower-cased, no trailing dot, no whitespace/slash/backslash/colon
// or control characters, at most 253 characters. IP literals pass
// through (the self-connection guard decides about those).
func normalizeSniffedHost(host string) (string, error) {
	host = strings.TrimSpace(strings.ToLower(host))
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return "", fmt.Errorf("empty sniffed host")
	}
	if len(host) > 253 {
		return "", fmt.Errorf("sniffed host too long")
	}
	for _, r := range host {
		if r <= 0x20 || r == 0x7f || r == '/' || r == '\\' || r == ':' || r == '?' || r == '#' {
			return "", fmt.Errorf("invalid character in sniffed host %q", host)
		}
	}
	return host, nil
}

// ClientHelloSNI parses the server_name extension out of a TLS
// ClientHello record. (Extracted verbatim from the retired
// sni_proxy.go: peekHost is the only remaining caller, and the
// parser belongs with the sniffing code.)
func ClientHelloSNI(record []byte) (string, bool) {
	if len(record) < 9 || record[0] != 0x16 || record[5] != 1 {
		return "", false
	}
	hsLen := int(record[6])<<16 | int(record[7])<<8 | int(record[8])
	// D2: tolerate a truncated record (degraded peek): clamp the
	// handshake length to what is buffered instead of rejecting
	// outright, so an SNI extension that already arrived still
	// parses. A record shorter than a minimal ClientHello still
	// fails below.
	if hsLen+9 > len(record) {
		if len(record)-9 < 34 {
			return "", false
		}
		hsLen = len(record) - 9
	}
	if hsLen < 34 {
		return "", false
	}
	h := record[9 : 9+hsLen]
	off := 34
	if off >= len(h) {
		return "", false
	}
	sid := int(h[off])
	off++
	if off+sid+2 > len(h) {
		return "", false
	}
	off += sid
	cs := int(binary.BigEndian.Uint16(h[off:]))
	off += 2
	if off+cs+1 > len(h) {
		return "", false
	}
	off += cs
	cm := int(h[off])
	off++
	if off+cm+2 > len(h) {
		return "", false
	}
	off += cm
	exts := int(binary.BigEndian.Uint16(h[off:]))
	off += 2
	// D2: clamp the extensions length to the buffered bytes (see
	// hsLen above); a truncated trailing extension still fails
	// in the loop below, but an SNI extension that arrived whole
	// parses.
	if off+exts > len(h) {
		exts = len(h) - off
	}
	for end := off + exts; off+4 <= end; {
		typ := binary.BigEndian.Uint16(h[off:])
		n := int(binary.BigEndian.Uint16(h[off+2:]))
		off += 4
		if off+n > end {
			return "", false
		}
		if typ == 0 && n >= 5 {
			list := h[off+2 : off+n]
			if list[0] == 0 {
				l := int(binary.BigEndian.Uint16(list[1:]))
				if l > 0 && 3+l <= len(list) {
					return strings.TrimSpace(string(list[3 : 3+l])), true
				}
			}
		}
		off += n
	}
	return "", false
}
