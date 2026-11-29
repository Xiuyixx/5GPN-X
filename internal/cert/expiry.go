// Certificate expiry watch and renewal-failure detection: the P6
// port of 5gpn-next's certrenew.ExpiryWatcher
// (internal/certrenew/expiry.go).
//
// Two alerts, both delivered through the Bot (the gateway process
// has no Telegram client; run-bot starts the watcher):
//   - ExpiryWatcher.Check: the certificate has less than WarnDays
//     (14) left — certbot should have renewed at 30 days, so 14
//     days left means automatic renewal has been failing for two
//     weeks. Deduped for 20 hours, persisted in a state file so a
//     gateway restart does not re-send.
//   - ExpiryWatcher.CheckRenewal: a certbot renewal run finished
//     but the certificate is still the old one — judged only when
//     the certificate really was inside its renewal window (less
//     than 30 days left at attempt time), so another lineage's
//     renewal on the same host never false-alarms. A successful
//     renewal afterwards sends one recovery notice.
package cert

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// WarnDays is the expiry-alert threshold. certbot starts renewing
// at 30 days left; 14 days left means renewal has failed for two
// weeks straight.
const WarnDays = 14

// AlertStateFile records the last expiry alert time. The renewal
// hooks restart the gateway twice a day on failure, so memory-only
// dedup would re-send after every restart.
const AlertStateFile = DefaultStateDir + "/cert-alert"

const remindEvery = 20 * time.Hour

// Renewal attempt/finished timestamps, written by the pre/post
// hooks (renewal_hooks.go). CheckRenewal reads them.
const (
	attemptFile     = DefaultStateDir + "/cert-renew-attempt"
	finishedFile    = DefaultStateDir + "/cert-renew-finished"
	renewAlertState = DefaultStateDir + "/cert-renew-alert"
)

// renewBefore matches certbot's default renew_before_expiry: only
// a certificate with less than 30 days left is actually renewed.
const renewBefore = 30 * 24 * time.Hour

// NotAfter reads the expiry of the first certificate in a PEM file.
func NotAfter(path string) (time.Time, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return time.Time{}, fmt.Errorf("%s 不是 PEM 证书", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter, nil
}

// ExpiryWatcher alerts on an expiring certificate and on failed
// renewals. Notify receives the (HTML) alert text; the Bot sends it
// to every admin.
type ExpiryWatcher struct {
	CertFile  string
	StateFile string
	Notify    func(text string)

	now func() time.Time
}

// notify sends an alert, or nothing when no notifier was
// configured (L28: a nil Notify used to panic the watcher).
func (w *ExpiryWatcher) notify(text string) {
	if w.Notify != nil {
		w.Notify(text)
	}
}

// Run checks once after first, then every interval, until ctx ends.
func (w *ExpiryWatcher) Run(ctx context.Context, first, interval time.Duration) {
	wait := first
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if err := w.Check(); err != nil {
			log.Printf("证书到期检查失败: %v", err)
		}
		wait = interval
	}
}

// Check performs one expiry check.
func (w *ExpiryWatcher) Check() error {
	notAfter, err := NotAfter(w.CertFile)
	if err != nil {
		return err
	}
	now := time.Now()
	if w.now != nil {
		now = w.now()
	}
	left := notAfter.Sub(now)
	last, alerted, err := w.lastAlert()
	if err != nil {
		return err
	}

	if left > WarnDays*24*time.Hour {
		if !alerted {
			return nil
		}
		if err := os.Remove(w.StateFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		w.notify(fmt.Sprintf("✅ <b>网关证书已续期</b>\n\n有效期至 <code>%s</code>", notAfter.Format("2006-01-02")))
		return nil
	}
	if alerted && now.Sub(last) < remindEvery {
		return nil
	}
	if err := os.WriteFile(w.StateFile, []byte(strconv.FormatInt(now.Unix(), 10)), 0o600); err != nil {
		return err
	}
	w.notify(expiryText(left, notAfter))
	return nil
}

func (w *ExpiryWatcher) lastAlert() (time.Time, bool, error) {
	raw, err := os.ReadFile(w.StateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		// Corrupt state counts as "alerted but due again now".
		return time.Time{}, true, nil
	}
	return time.Unix(sec, 0), true, nil
}

func expiryText(left time.Duration, notAfter time.Time) string {
	date := notAfter.Format("2006-01-02")
	if left <= 0 {
		return fmt.Sprintf("🚨 <b>网关证书已过期</b>\n\n"+
			"已于 <code>%s</code> 过期。手机加密 DNS 握手会全部失败，"+
			"除 Telegram 等直连 IP 的应用外都会断网。\n\n"+
			"请在服务器上执行 <code>certbot renew</code>，"+
			"并查看 <code>/var/log/letsencrypt/letsencrypt.log</code>。", date)
	}
	when := fmt.Sprintf("%d 天后", int(left.Hours()/24))
	if left < 24*time.Hour {
		when = "24 小时内"
	}
	return fmt.Sprintf("⚠️ <b>网关证书%s过期</b>\n\n"+
		"到期 <code>%s</code>。certbot 本应在剩余 30 天时自动续期，"+
		"说明续期一直在失败。\n\n"+
		"请在服务器上执行 <code>certbot renew --dry-run</code> 排查。", when, date)
}

// RunRenewal checks the last renewal outcome every interval until
// ctx ends.
func (w *ExpiryWatcher) RunRenewal(ctx context.Context, interval time.Duration) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
		if err := w.CheckRenewal(); err != nil {
			log.Printf("证书续期结果检查失败: %v", err)
		}
	}
}

// CheckRenewal judges whether certbot's most recent renewal failed
// and alerts.
//
// There is no need to wait for the 14-day expiry alert: certbot
// starts retrying twice a day at 30 days left, and the first
// failure should already be visible. A failure counts only when
// this certificate really was inside its renewal window, the run
// finished, and the certificate is still the old one; another
// lineage's renewal on the same host never false-alarms.
func (w *ExpiryWatcher) CheckRenewal() error {
	attempt, ok1 := readUnix(w.path(attemptFile))
	finished, ok2 := readUnix(w.path(finishedFile))
	if !ok1 || !ok2 || finished.Before(attempt) {
		return nil
	}
	notBefore, notAfter, err := certValidity(w.CertFile)
	if err != nil {
		return err
	}
	statePath := w.path(renewAlertState)
	lastAlert, alerted := readUnix(statePath)

	// Let's Encrypt backdates NotBefore by one hour.
	renewed := notBefore.After(attempt.Add(-2 * time.Hour))
	due := notAfter.Sub(attempt) < renewBefore
	if renewed || !due {
		if alerted {
			if err := os.Remove(statePath); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			if renewed {
				w.notify(fmt.Sprintf("✅ <b>网关证书已续期</b>\n\n有效期至 <code>%s</code>",
					notAfter.In(beijing).Format("2006-01-02")))
			}
		}
		return nil
	}
	if alerted && finished.Sub(lastAlert) < remindEvery {
		return nil
	}
	if err := os.WriteFile(statePath, []byte(strconv.FormatInt(finished.Unix(), 10)), 0o600); err != nil {
		return err
	}
	left := int(notAfter.Sub(finished).Hours() / 24)
	w.notify(fmt.Sprintf("⚠️ <b>网关证书续期失败</b>\n\n"+
		"证书还剩 %d 天（到期 <code>%s</code>）。certbot 每天会自动重试两次，"+
		"续期期间网关不再停服。\n\n请在服务器上查看 <code>/var/log/letsencrypt/letsencrypt.log</code>。",
		left, notAfter.In(beijing).Format("2006-01-02")))
	return nil
}

// path places the renewal state files next to StateFile, so tests
// can point the watcher at a temp directory.
func (w *ExpiryWatcher) path(def string) string {
	if w.StateFile == "" || w.StateFile == AlertStateFile {
		return def
	}
	return filepath.Join(filepath.Dir(w.StateFile), filepath.Base(def))
}

var beijing = time.FixedZone("Asia/Shanghai", 8*60*60)

func readUnix(path string) (time.Time, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, false
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || sec <= 0 {
		return time.Time{}, false
	}
	return time.Unix(sec, 0), true
}

func certValidity(path string) (time.Time, time.Time, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return time.Time{}, time.Time{}, fmt.Errorf("%s 不是 PEM 证书", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	return cert.NotBefore, cert.NotAfter, nil
}
