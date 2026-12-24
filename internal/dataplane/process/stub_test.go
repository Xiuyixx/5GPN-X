package process

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// fakeMihomoScript enforces the CLI used by tests without opening a listener.
const fakeMihomoScript = `#!/bin/sh
case "$1" in
  -v)
    echo "Mihomo Meta v${FAKE_VERSION:-` + Version + `} linux amd64 with go1.23"
    ;;
  -t)
    [ "$#" = 3 ] && [ "$2" = "-f" ] || exit 2
    if [ ! -f "$3" ]; then
      echo "FATAL: config file not found: $3" >&2
      exit 1
    fi
    if grep -q BAD_CONFIG "$3"; then
      echo "FATAL: invalid config: bad field at line 1" >&2
      exit 1
    fi
    ;;
  -d)
    [ "$#" = 4 ] && [ "$3" = "-f" ] && [ "$2" = "$(dirname "$4")" ] && [ -f "$4" ] || exit 2
    echo "mihomo starting with config $4"
    echo "INFO: socks inbound listening" >&2
    if [ "$FAKE_RUN_MODE" = crash ] || grep -q CRASH_ON_RUN "$4"; then
      echo "FATAL: outbound dial failed: connection refused" >&2
      exit 3
    fi
    [ "$FAKE_RUN_MODE" = exit0 ] && exit 0
    trap 'exit 0' TERM INT
    while :; do sleep 0.2; done
    ;;
  *) exit 2 ;;
esac
`

// writeStub writes the fake mihomo script to dir and returns its
// path (0755).
func writeStub(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "mihomo")
	if err := os.WriteFile(path, []byte(fakeMihomoScript), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeConfig writes content to dir/name and returns the path.
func writeConfig(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const testConfigFormat = `{"log-level":"info","socks-port":%d,"allow-lan":false,"rules":["MATCH,DIRECT"]}`

var validConfig = fmt.Sprintf(testConfigFormat, 7891)

// testInstance builds a stopped Instance backed by the stub,
// with fast timeouts suitable for tests.
func testInstance(t *testing.T, dir string, extra func(*Config)) *Instance {
	t.Helper()
	stub := writeStub(t, dir)
	cfgPath := ConfigPathFor(dir, "test")
	cfg := Config{
		Name:        "test",
		BinaryPath:  stub,
		ConfigPath:  cfgPath,
		LogDir:      filepath.Join(dir, "log"),
		SocksPort:   7891,
		StopTimeout: 2 * time.Second,
		GracePeriod: 100 * time.Millisecond,
		MaxLogBytes: 1 << 20,
		MaxLogFiles: 2,
		Restart:     RestartPolicy{MaxRestarts: 2, InitialBackoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond},
		SkipCheck:   false,
	}
	if extra != nil {
		extra(&cfg)
	}
	if cfg.ConfigPath == cfgPath {
		writeConfig(t, dir, "test.yaml", fmt.Sprintf(testConfigFormat, cfg.SocksPort))
	}
	inst, err := NewInstance(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inst.Stop() })
	return inst
}

// startTestInstance starts inst and fails the test on error.
func startTestInstance(t *testing.T, inst *Instance) {
	t.Helper()
	if err := inst.Start(context.Background()); err != nil {
		t.Fatalf("start test instance: %v", err)
	}
}

// fakeSOCKS is a minimal SOCKS5 server for health tests. Modes:
//
//	relay: CONNECT then dial the requested target and relay bytes.
//	hang:  reply CONNECT success, then hold the connection open
//	       without relaying (the optimistic-accept false positive).
//	refuse: reply CONNECT with code 5 (connection refused).
type fakeSOCKS struct {
	t       *testing.T
	ln      net.Listener
	mode    string
	mu      sync.Mutex
	targets []string // requested "host:port" values, in order
	done    chan struct{}
}

func startFakeSOCKS(t *testing.T, mode string) *fakeSOCKS {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeSOCKS{t: t, ln: ln, mode: mode, done: make(chan struct{})}
	go s.serve()
	t.Cleanup(func() {
		close(s.done)
		_ = ln.Close()
	})
	return s
}

func (s *fakeSOCKS) Addr() string { return s.ln.Addr().String() }

func (s *fakeSOCKS) Targets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.targets...)
}

func (s *fakeSOCKS) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *fakeSOCKS) handle(conn net.Conn) {
	defer conn.Close()
	// Greeting: VER, NMETHODS, METHODS.
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return
	}
	if head[0] != 5 {
		return
	}
	if _, err := io.ReadFull(conn, make([]byte, int(head[1]))); err != nil {
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}
	// Request: VER CMD RSV ATYP + addr + port.
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	if req[0] != 5 || req[1] != 1 {
		return
	}
	var host string
	switch req[3] {
	case 1: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 4: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3: // domain
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = string(b)
	default:
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBytes); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBytes))
	target := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	s.mu.Lock()
	s.targets = append(s.targets, target)
	s.mu.Unlock()

	switch s.mode {
	case "refuse":
		_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	case "hang":
		_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		// Hold the connection: the client must time out, not
		// get an error — this is the false-positive shape.
		buf := make([]byte, 1024)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	default: // relay
		up, err := net.DialTimeout("tcp", target, 3*time.Second)
		if err != nil {
			_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, conn); done <- struct{}{} }()
		go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
		<-done
	}
}

// selfSignedCert returns a TLS cert for 127.0.0.1 / ::1 / localhost.
func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost", "one.one.one.one", "dns.google"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// serveGenerate204 serves "HTTP/1.1 204 No Content" to any request
// on ln (plain or TLS). It returns the listener address.
func serveGenerate204(t *testing.T, ln net.Listener, cert *tls.Certificate) string {
	t.Helper()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if cert != nil {
					tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}})
					if err := tc.Handshake(); err != nil {
						return
					}
					c = tc
				}
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 4096)
				if _, err := c.Read(buf); err != nil {
					return
				}
				_, _ = c.Write([]byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String()
}

func listenTCP(t *testing.T, network, addr string) net.Listener {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("cannot listen on %s %s: %v", network, addr, err)
	}
	return ln
}
