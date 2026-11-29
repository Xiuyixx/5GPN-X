package process

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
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

// fakeSingBox is a shell-script stub standing in for the real
// sing-box binary. It understands the three subcommands this
// package invokes:
//
//	version          prints "sing-box version ${FAKE_VERSION:-1.14.5}"
//	check -c <file>  exits 1 when the file is missing or contains
//	                 BAD_CONFIG (stderr carries a sing-box-like
//	                 error), else 0
//	run -c <file>    prints startup lines, then:
//	                   - exits 3 when the config contains
//	                     CRASH_ON_RUN, or FAKE_RUN_MODE=crash
//	                   - exits 0 when FAKE_RUN_MODE=exit0
//	                   - otherwise sleeps until SIGTERM (trap)
//
// The stub never touches the network; the real binary is only
// exercised on the server.
const fakeSingBoxScript = `#!/bin/sh
cfg=""
case "$1" in
  version)
    echo "sing-box version ${FAKE_VERSION:-1.14.5}"
    echo "Environment: go1.27.4 linux/amd64"
    echo "Tags: with_gvisor,with_quic,with_clash_api"
    exit 0
    ;;
  check)
    shift
    while [ $# -gt 0 ]; do
      case "$1" in
        -c) cfg="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    if [ -z "$cfg" ] || [ ! -f "$cfg" ]; then
      echo "FATAL: config file not found: $cfg" >&2
      exit 1
    fi
    if grep -q BAD_CONFIG "$cfg" 2>/dev/null; then
      echo "FATAL: invalid config: bad field at line 1" >&2
      exit 1
    fi
    exit 0
    ;;
  run)
    shift
    while [ $# -gt 0 ]; do
      case "$1" in
        -c) cfg="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    echo "sing-box starting with config $cfg"
    echo "INFO: socks inbound listening" >&2
    if [ -n "$cfg" ] && grep -q CRASH_ON_RUN "$cfg" 2>/dev/null; then
      echo "FATAL: outbound dial failed: connection refused" >&2
      exit 3
    fi
    case "${FAKE_RUN_MODE:-stay}" in
      crash)
        echo "FATAL: outbound dial failed: connection refused" >&2
        exit 3
        ;;
      exit0)
        exit 0
        ;;
      *)
        trap 'exit 0' TERM INT
        while :; do sleep 0.2; done
        ;;
    esac
    ;;
  *)
    echo "unknown command: $1" >&2
    exit 2
    ;;
esac
`

// writeStub writes the fake sing-box script to dir and returns its
// path (0755).
func writeStub(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(path, []byte(fakeSingBoxScript), 0o755); err != nil {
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

const validConfig = `{"log": {"level": "info"}, "outbounds": [{"type": "direct", "tag": "out"}]}`

// testInstance builds a stopped Instance backed by the stub,
// with fast timeouts suitable for tests.
func testInstance(t *testing.T, dir string, extra func(*Config)) *Instance {
	t.Helper()
	stub := writeStub(t, dir)
	cfgPath := writeConfig(t, dir, "test.json", validConfig)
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

// makeTarball builds a .tar.gz in memory from name -> (content, mode).
func makeTarball(t *testing.T, files map[string]struct {
	content []byte
	mode    int64
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, f := range files {
		hdr := &tar.Header{Name: name, Mode: f.mode, Size: int64(len(f.content)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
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
