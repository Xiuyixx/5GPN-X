package egress

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"testing"
	"time"
)

// fakeSOCKS5Relay is a minimal SOCKS5 server for tests: it answers
// the greeting, accepts CONNECT, dials the requested target for
// real, and then relays bytes both ways. refuse makes it reject
// CONNECT; blackhole makes it accept CONNECT and then never relay
// (the optimistic-reply trap VerifyEgress must not fall for).
type fakeSOCKS5Relay struct {
	t         *testing.T
	ln        net.Listener
	refuse    bool
	blackhole bool
}

func startFakeSOCKS5Relay(t *testing.T, refuse, blackhole bool) *fakeSOCKS5Relay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSOCKS5Relay{t: t, ln: ln, refuse: refuse, blackhole: blackhole}
	go f.serve()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *fakeSOCKS5Relay) addr() string { return f.ln.Addr().String() }

func (f *fakeSOCKS5Relay) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeSOCKS5Relay) handle(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	hello := make([]byte, 3)
	if _, err := io.ReadFull(r, hello); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(r, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		l, err := r.ReadByte()
		if err != nil {
			return
		}
		b := make([]byte, int(l))
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(r, portBytes); err != nil {
		return
	}
	port := int(portBytes[0])<<8 | int(portBytes[1])
	if f.refuse {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	if f.blackhole {
		// Accept, then never relay: the client must time out
		// on the end-to-end read, not trust the CONNECT reply.
		time.Sleep(30 * time.Second)
		return
	}
	up, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, r); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}

func startGenerate204(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				fmt.Fprint(c, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func TestVerifyEgressPassesThroughRelay(t *testing.T) {
	httpAddr := startGenerate204(t)
	_, port, _ := net.SplitHostPort(httpAddr)
	orig := VerifyTargets
	VerifyTargets = []VerifyTarget{{Host: "127.0.0.1", Port: port, Path: "/generate_204"}}
	defer func() { VerifyTargets = orig }()

	relay := startFakeSOCKS5Relay(t, false, false)
	if err := VerifyEgress(relay.addr(), 5*time.Second); err != nil {
		t.Fatalf("VerifyEgress: %v", err)
	}
}

func TestVerifyEgressRejectsRefusingBridge(t *testing.T) {
	relay := startFakeSOCKS5Relay(t, true, false)
	if err := VerifyEgress(relay.addr(), 5*time.Second); err == nil {
		t.Fatal("VerifyEgress accepted a bridge that refuses CONNECT")
	}
}

func TestVerifyEgressRejectsBlackholeBridge(t *testing.T) {
	httpAddr := startGenerate204(t)
	_, port, _ := net.SplitHostPort(httpAddr)
	orig := VerifyTargets
	VerifyTargets = []VerifyTarget{{Host: "127.0.0.1", Port: port, Path: "/generate_204"}}
	defer func() { VerifyTargets = orig }()

	// The bridge accepts CONNECT and then stays silent: only the
	// end-to-end read can catch it, within the timeout.
	relay := startFakeSOCKS5Relay(t, false, true)
	if err := VerifyEgress(relay.addr(), 2*time.Second); err == nil {
		t.Fatal("VerifyEgress accepted a bridge that never relays")
	}
}

func TestVerifyEgressRejectsUnreachableBridge(t *testing.T) {
	if err := VerifyEgress("127.0.0.1:1", 2*time.Second); err == nil {
		t.Fatal("VerifyEgress accepted an unreachable bridge")
	}
}

// TestProbeSocks5IPv6WithLocalServer proves the probe does a real
// TLS handshake through the relay (not just a SOCKS reply).
func TestProbeSocks5IPv6WithLocalServer(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback in this environment: " + err.Error())
	}
	cert := localTestCert(t)
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer tlsLn.Close()
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	_, port, _ := net.SplitHostPort(tlsLn.Addr().String())
	orig := IPv6ProbeTargets
	IPv6ProbeTargets = []IPv6ProbeTarget{{Addr: "::1", Port: port, SNI: "localhost"}}
	defer func() { IPv6ProbeTargets = orig }()

	relay := startFakeSOCKS5Relay(t, false, false)
	if !ProbeSocks5IPv6(relay.addr(), 4*time.Second) {
		t.Fatal("ProbeSocks5IPv6 = false for a relay that completes a TLS handshake")
	}
}

func TestProbeSocks5IPv6FalseWhenRefused(t *testing.T) {
	relay := startFakeSOCKS5Relay(t, true, false)
	if ProbeSocks5IPv6(relay.addr(), 2*time.Second) {
		t.Fatal("ProbeSocks5IPv6 = true for a refusing bridge")
	}
}

func TestFirstByteTimeoutFor(t *testing.T) {
	if got := FirstByteTimeoutFor("93.184.216.34:443"); got != FirstByteTimeout {
		t.Fatalf("IPv4 budget = %v, want %v", got, FirstByteTimeout)
	}
	if got := FirstByteTimeoutFor("[2001:db8::1]:443"); got != 2*time.Second {
		t.Fatalf("IPv6 budget = %v, want 2s", got)
	}
}

// localTestCert returns a self-signed certificate for localhost /
// ::1 (test-only; the probe uses InsecureSkipVerify by design).
func localTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("::1"), net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(
		pemEncode("CERTIFICATE", der),
		pemEncodeECKey(t, key),
	)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func pemEncode(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func pemEncodeECKey(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}
