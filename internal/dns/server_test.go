package dns

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

// insecureTLSConfig is only for the self-signed test certificate.
func insecureTLSConfig() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}

// TestServerServesPipelineRejectWithoutUpstream starts the real
// server (plain + DoT listeners) and checks that an AAAA query is
// answered with an empty NOERROR by the pipeline — no upstream
// traffic is involved, so this runs without network access.
func TestServerServesPipelineRejectWithoutUpstream(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	writeSelfSignedCert(t, certFile, keyFile)

	srv, err := NewServer(Config{
		DoTListen: "127.0.0.1:0",
		DNSListen: "127.0.0.1:0",
		Upstream:  []string{"1.1.1.1:53"},
		GatewayIP: "203.0.113.10",
		CertFile:  certFile,
		KeyFile:   keyFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	// Serve returns only after Listen; poll until the listeners exist.
	var plainAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		if srv.tcp != nil {
			plainAddr = srv.tcp.Addr().String()
		}
		srv.mu.Unlock()
		if plainAddr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if plainAddr == "" {
		t.Fatal("server did not start listening")
	}
	client := &mdns.Client{Net: "tcp", Timeout: 5 * time.Second}
	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeAAAA)
	resp, _, err := client.Exchange(req, plainAddr)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Rcode != mdns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("AAAA via server = rcode %d answers %d, want empty NOERROR", resp.Rcode, len(resp.Answer))
	}
	cancel()
	select {
	case err := <-done:
		if err != nil && err != context.Canceled {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop after context cancel")
	}
}

// TestServerDoTRefusesNonClient starts the real DoT listener and
// checks that a query from a non-client source (127.0.0.1 is not in
// 172.22.0.0/16) is REFUSED — the open-resolver封堵 at the wire
// level. No upstream traffic is involved.
func TestServerDoTRefusesNonClient(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	writeSelfSignedCert(t, certFile, keyFile)

	srv, err := NewServer(Config{
		DoTListen: "127.0.0.1:0",
		DNSListen: "127.0.0.1:0",
		Upstream:  []string{"1.1.1.1:53"},
		GatewayIP: "203.0.113.10",
		CertFile:  certFile,
		KeyFile:   keyFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	var dotAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		if srv.dot != nil {
			dotAddr = srv.dot.Addr().String()
		}
		srv.mu.Unlock()
		if dotAddr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if dotAddr == "" {
		t.Fatal("server did not start listening")
	}
	client := &mdns.Client{Net: "tcp-tls", Timeout: 5 * time.Second, TLSConfig: insecureTLSConfig()}
	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	resp, _, err := client.Exchange(req, dotAddr)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Rcode != mdns.RcodeRefused {
		t.Fatalf("DoT A from 127.0.0.1 = rcode %d, want REFUSED (non-client source)", resp.Rcode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil && err != context.Canceled {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop after context cancel")
	}
}

// TestServerDoTUsesGetCertificate pins the P6 wiring: when
// Config.GetCertificate is set (a cert.KeyPair in production), the
// DoT listener calls it on every handshake, so a rotated
// certificate is served with no restart. The first handshake gets
// the first certificate, the second — after the function starts
// returning the second — gets the second.
func TestServerDoTUsesGetCertificate(t *testing.T) {
	dir := t.TempDir()
	firstCert, firstKey := filepath.Join(dir, "first.pem"), filepath.Join(dir, "first-key.pem")
	secondCert, secondKey := filepath.Join(dir, "second.pem"), filepath.Join(dir, "second-key.pem")
	writeSelfSignedCertCN(t, firstCert, firstKey, "first.example")
	writeSelfSignedCertCN(t, secondCert, secondKey, "second.example")
	first, err := tls.LoadX509KeyPair(firstCert, firstKey)
	if err != nil {
		t.Fatal(err)
	}
	second, err := tls.LoadX509KeyPair(secondCert, secondKey)
	if err != nil {
		t.Fatal(err)
	}
	current := &first
	getCert := func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return current, nil }

	// Config.Validate still requires CertFile/KeyFile; the static
	// pair is never served while GetCertificate is set.
	srv, err := NewServer(Config{
		DoTListen:      "127.0.0.1:0",
		DNSListen:      "127.0.0.1:0",
		Upstream:       []string{"1.1.1.1:53"},
		GatewayIP:      "203.0.113.10",
		CertFile:       firstCert,
		KeyFile:        firstKey,
		GetCertificate: getCert,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	var dotAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		if srv.dot != nil {
			dotAddr = srv.dot.Addr().String()
		}
		srv.mu.Unlock()
		if dotAddr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if dotAddr == "" {
		t.Fatal("server did not start listening")
	}
	peerCN := func() string {
		conn, err := tls.Dial("tcp", dotAddr, insecureTLSConfig())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		peer := conn.ConnectionState().PeerCertificates
		if len(peer) == 0 {
			t.Fatal("handshake returned no peer certificate")
		}
		return peer[0].Subject.CommonName
	}
	if got := peerCN(); got != "first.example" {
		t.Fatalf("first handshake CN = %q, want first.example", got)
	}
	current = &second
	if got := peerCN(); got != "second.example" {
		t.Fatalf("second handshake CN = %q, want second.example (rotated without restart)", got)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil && err != context.Canceled {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop after context cancel")
	}
}

func writeSelfSignedCert(t *testing.T, certFile, keyFile string) {
	t.Helper()
	writeSelfSignedCertCN(t, certFile, keyFile, "localhost")
}

func writeSelfSignedCertCN(t *testing.T, certFile, keyFile, cn string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certOut, err := os.Create(certFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatal(err)
	}
	certOut.Close()
	keyOut, err := os.Create(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := pem.Encode(keyOut, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}); err != nil {
		t.Fatal(err)
	}
	keyOut.Close()
}

// A dead plaintext diagnostic listener must not kill DoT: Serve
// keeps running and the listener is restarted with backoff.
func TestServerPlaintextListenerDeathKeepsDoT(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	writeSelfSignedCert(t, certFile, keyFile)

	srv, err := NewServer(Config{
		DoTListen: "127.0.0.1:0",
		DNSListen: "127.0.0.1:0",
		Upstream:  []string{"1.1.1.1:53"},
		GatewayIP: "203.0.113.10",
		CertFile:  certFile,
		KeyFile:   keyFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()

	// Wait until both listeners are up, then kill the plaintext one.
	var plainAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		if srv.tcp != nil {
			plainAddr = srv.tcp.Addr().String()
		}
		srv.mu.Unlock()
		if plainAddr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if plainAddr == "" {
		t.Fatal("server did not start listening")
	}
	srv.mu.Lock()
	ln := srv.tcp
	srv.mu.Unlock()
	if err := ln.Close(); err != nil {
		t.Fatalf("close plaintext listener: %v", err)
	}

	// Serve must still be running after the restart backoff
	// (1s), and the plaintext listener must answer again on a
	// (possibly new) port.
	answered := false
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("Serve returned after plaintext listener died: %v", err)
		default:
		}
		srv.mu.Lock()
		addr := ""
		if srv.tcp != nil {
			addr = srv.tcp.Addr().String()
		}
		srv.mu.Unlock()
		if addr != "" {
			client := &mdns.Client{Net: "tcp", Timeout: 2 * time.Second}
			req := new(mdns.Msg)
			req.SetQuestion("example.com.", mdns.TypeAAAA)
			if resp, _, err := client.Exchange(req, addr); err == nil && resp.Rcode == mdns.RcodeSuccess {
				answered = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !answered {
		t.Fatal("plaintext diagnostic listener did not come back after being killed")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil && err != context.Canceled {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop after context cancel")
	}
}
