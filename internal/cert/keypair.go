// KeyPair hot-loads the DoT certificate: the P6 port of 5gpn-next's
// certrenew.KeyPair (internal/certrenew/reload.go).
//
// This closes the M14 leftover gap: the certbot.timer renewal used to
// replace /etc/mosdns/certs/fullchain.pem + privkey.pem (via the deploy
// hook) while the gateway kept serving the certificate it loaded at
// startup, so a renewal never took effect until the next restart.
// With a KeyPair wired as tls.Config.GetCertificate, the new
// certificate is picked up within one check interval, no restart.
//
// The check runs at most once per reloadCheckInterval (30s) per
// handshake; only a changed mtime triggers a re-parse, and a
// re-parse failure (e.g. certbot replaced only one half of the pair)
// keeps serving the old certificate and logs, never fails a
// handshake the old certificate could have served.
package cert

import (
	"crypto/tls"
	"log"
	"os"
	"sync"
	"time"
)

// reloadCheckInterval bounds how often GetCertificate stats the files.
// A var (not a const) so tests can force a re-check without sleeping.
var reloadCheckInterval = 30 * time.Second

// KeyPair is a hot-reloading certificate pair for one TLS listener.
// DoT and any future HTTPS listener share one instance through
// GetCertificate, so both always serve the same (newest) certificate.
type KeyPair struct {
	certFile, keyFile string

	// Logf receives reload diagnostics. Nil means log.Printf.
	Logf func(format string, args ...any)

	mu      sync.Mutex
	cert    *tls.Certificate
	mtime   time.Time
	checked time.Time
}

// LoadKeyPair loads the pair once; failure is a hard error, exactly
// like tls.LoadX509KeyPair — a gateway that cannot load its initial
// certificate must fail fast at startup, not serve with no cert.
func LoadKeyPair(certFile, keyFile string) (*KeyPair, error) {
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	kp := &KeyPair{certFile: certFile, keyFile: keyFile, cert: &c, checked: time.Now()}
	kp.mtime = kp.newestMTime()
	return kp, nil
}

func (kp *KeyPair) logf(format string, args ...any) {
	if kp.Logf != nil {
		kp.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

// GetCertificate satisfies tls.Config.GetCertificate.
func (kp *KeyPair) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	kp.mu.Lock()
	defer kp.mu.Unlock()
	if time.Since(kp.checked) < reloadCheckInterval {
		return kp.cert, nil
	}
	kp.checked = time.Now()
	mt := kp.newestMTime()
	if mt.IsZero() || !mt.After(kp.mtime) {
		return kp.cert, nil
	}
	c, err := tls.LoadX509KeyPair(kp.certFile, kp.keyFile)
	if err != nil {
		kp.logf("证书文件已变化但加载失败，继续使用旧证书: %v", err)
		return kp.cert, nil
	}
	kp.cert, kp.mtime = &c, mt
	kp.logf("已加载续期后的新证书 %s", kp.certFile)
	return kp.cert, nil
}

// newestMTime takes the newer mtime of the certificate and the key.
// The live directory is a symlink farm into archive/, and os.Stat
// follows symlinks, so a renewal that swaps the symlink target is
// visible here (as is the deploy-hook copy into /etc/mosdns/certs/).
func (kp *KeyPair) newestMTime() time.Time {
	var newest time.Time
	for _, p := range []string{kp.certFile, kp.keyFile} {
		if st, err := os.Stat(p); err == nil && st.ModTime().After(newest) {
			newest = st.ModTime()
		}
	}
	return newest
}
