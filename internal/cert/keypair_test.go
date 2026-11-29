package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeKeyPair writes a self-signed certificate (CN + DNSNames
// gw.example) and its EC private key, with controllable validity.
// keyPath "" means "certificate only" (expiry tests).
func writeKeyPair(t *testing.T, certPath, keyPath string, notBefore, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "gw.example"},
		DNSNames:     []string{"gw.example"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if keyPath == "" {
		return
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadKeyPairRejectsMissingFiles(t *testing.T) {
	if _, err := LoadKeyPair(filepath.Join(t.TempDir(), "cert.pem"), filepath.Join(t.TempDir(), "key.pem")); err == nil {
		t.Fatal("missing certificate files should fail fast, like tls.LoadX509KeyPair")
	}
}

// TestKeyPairReloadsRenewedCert is the M14 regression: after a
// timer renewal replaces the certificate files, the next handshake
// (past the 30s check) serves the new certificate with no restart.
func TestKeyPairReloadsRenewedCert(t *testing.T) {
	dir := t.TempDir()
	cf, kf := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeKeyPair(t, cf, kf, time.Now().Add(-time.Hour), time.Now().Add(10*24*time.Hour))
	kp, err := LoadKeyPair(cf, kf)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := kp.GetCertificate(&tls.ClientHelloInfo{})

	writeKeyPair(t, cf, kf, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	future := time.Now().Add(time.Minute)
	if err := os.Chtimes(cf, future, future); err != nil {
		t.Fatal(err)
	}
	kp.checked = time.Time{}
	second, _ := kp.GetCertificate(&tls.ClientHelloInfo{})
	if second == first {
		t.Fatal("证书文件已更新却仍返回旧证书")
	}

	// Only half the pair replaced (new cert, old key): keep serving
	// the current certificate instead of failing handshakes.
	writeKeyPair(t, cf, "", time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	later := future.Add(time.Minute)
	_ = os.Chtimes(cf, later, later)
	kp.checked = time.Time{}
	third, err := kp.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || third != second {
		t.Fatal("新证书与私钥不匹配时应继续用旧证书")
	}
}

// TestKeyPairSkipsReloadWhenUnchanged pins the mtime guard: a
// re-check with unchanged files must not re-parse (and must return
// the identical certificate).
func TestKeyPairSkipsReloadWhenUnchanged(t *testing.T) {
	dir := t.TempDir()
	cf, kf := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeKeyPair(t, cf, kf, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	kp, err := LoadKeyPair(cf, kf)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := kp.GetCertificate(&tls.ClientHelloInfo{})
	kp.checked = time.Time{}
	second, _ := kp.GetCertificate(&tls.ClientHelloInfo{})
	if second != first {
		t.Fatal("文件未变时应返回同一证书")
	}
}

// TestKeyPairThrottlesChecks pins the 30s bound: a second handshake
// inside the interval must not stat the files at all.
func TestKeyPairThrottlesChecks(t *testing.T) {
	dir := t.TempDir()
	cf, kf := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeKeyPair(t, cf, kf, time.Now().Add(-time.Hour), time.Now().Add(10*24*time.Hour))
	kp, err := LoadKeyPair(cf, kf)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := kp.GetCertificate(&tls.ClientHelloInfo{})
	// Replace the files with a newer pair, but keep the check
	// timestamp fresh: the new certificate must NOT be picked up
	// until the interval passes.
	writeKeyPair(t, cf, kf, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	second, _ := kp.GetCertificate(&tls.ClientHelloInfo{})
	if second != first {
		t.Fatal("30 秒检查间隔内不应重新加载证书")
	}
}
