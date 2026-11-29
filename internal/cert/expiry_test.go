package cert

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func newWatcher(t *testing.T, notAfter time.Time, clock *fakeClock) (*ExpiryWatcher, *[]string) {
	t.Helper()
	dir := t.TempDir()
	cert := filepath.Join(dir, "fullchain.pem")
	writeKeyPair(t, cert, "", notAfter.Add(-90*24*time.Hour), notAfter)
	var sent []string
	w := &ExpiryWatcher{
		CertFile:  cert,
		StateFile: filepath.Join(dir, "cert-alert"),
		Notify:    func(text string) { sent = append(sent, text) },
		now:       clock.now,
	}
	return w, &sent
}

func TestExpiryWatcherQuietWhenHealthy(t *testing.T) {
	clock := &fakeClock{time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)}
	w, sent := newWatcher(t, clock.t.Add(40*24*time.Hour), clock)
	if err := w.Check(); err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 0 {
		t.Fatalf("证书剩余 40 天不应告警: %q", *sent)
	}
}

func TestExpiryWatcherRemindsDailyAndRecovers(t *testing.T) {
	clock := &fakeClock{time.Date(2026, 9, 15, 0, 0, 0, 0, time.UTC)}
	notAfter := clock.t.Add(10 * 24 * time.Hour)
	w, sent := newWatcher(t, notAfter, clock)

	if err := w.Check(); err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 1 || !strings.Contains((*sent)[0], "10 天后过期") {
		t.Fatalf("剩余 10 天应告警一次: %q", *sent)
	}

	// 12 小时后的周期检查，以及网关被续期钩子重启后的新实例，都不应重复推送。
	clock.t = clock.t.Add(12 * time.Hour)
	restarted := &ExpiryWatcher{CertFile: w.CertFile, StateFile: w.StateFile, Notify: w.Notify, now: clock.now}
	if err := restarted.Check(); err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 1 {
		t.Fatalf("20 小时内不应重复提醒: %q", *sent)
	}

	clock.t = clock.t.Add(12 * time.Hour)
	if err := restarted.Check(); err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 2 {
		t.Fatalf("隔天应再次提醒: %q", *sent)
	}

	clock.t = notAfter.Add(time.Hour)
	if err := restarted.Check(); err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 3 || !strings.Contains((*sent)[2], "已过期") {
		t.Fatalf("过期后应发送过期告警: %q", *sent)
	}

	writeKeyPair(t, w.CertFile, "", clock.t.Add(-time.Hour), clock.t.Add(90*24*time.Hour))
	if err := restarted.Check(); err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 4 || !strings.Contains((*sent)[3], "已续期") {
		t.Fatalf("续期后应发一次恢复通知: %q", *sent)
	}
	if _, err := os.Stat(w.StateFile); !os.IsNotExist(err) {
		t.Fatalf("恢复后应清除告警状态: %v", err)
	}
	if err := restarted.Check(); err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 4 {
		t.Fatalf("恢复通知只发一次: %q", *sent)
	}
}

func TestNotAfterRejectsNonPEM(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(p, []byte("not a cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NotAfter(p); err == nil {
		t.Fatal("非 PEM 内容应返回错误")
	}
}

func TestCheckRenewal(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	cert := filepath.Join(dir, "fullchain.pem")
	var sent []string
	w := &ExpiryWatcher{CertFile: cert, StateFile: filepath.Join(dir, "cert-alert"),
		Notify: func(s string) { sent = append(sent, s) }}
	stamp := func(name string, tm time.Time) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(strconv.FormatInt(tm.Unix(), 10)), 0o600); err != nil {
			panic(err)
		}
	}

	// 剩 25 天、续期跑完证书仍是旧的：失败，告警一次。
	writeKeyPair(t, cert, "", now.Add(-65*24*time.Hour), now.Add(25*24*time.Hour))
	stamp("cert-renew-attempt", now.Add(-5*time.Minute))
	stamp("cert-renew-finished", now.Add(-4*time.Minute))
	if err := w.CheckRenewal(); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || !strings.Contains(sent[0], "续期失败") {
		t.Fatalf("sent = %v", sent)
	}
	if err := w.CheckRenewal(); err != nil || len(sent) != 1 {
		t.Fatalf("同一次失败不应重复告警: %v %v", err, sent)
	}

	// 续期成功：证书换新，发恢复通知。
	writeKeyPair(t, cert, "", now.Add(-time.Hour), now.Add(89*24*time.Hour))
	if err := w.CheckRenewal(); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 || !strings.Contains(sent[1], "已续期") {
		t.Fatalf("sent = %v", sent)
	}

	// 证书还剩 60 天时 certbot 只是在续同机别的证书：不算失败。
	sent = nil
	writeKeyPair(t, cert, "", now.Add(-30*24*time.Hour), now.Add(60*24*time.Hour))
	if err := w.CheckRenewal(); err != nil || len(sent) != 0 {
		t.Fatalf("未到续期窗口不应告警: %v %v", err, sent)
	}
}

func TestCheckRenewalIgnoresMissingStamps(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "fullchain.pem")
	writeKeyPair(t, cert, "", time.Now().Add(-time.Hour), time.Now().Add(10*24*time.Hour))
	var sent []string
	w := &ExpiryWatcher{CertFile: cert, StateFile: filepath.Join(dir, "cert-alert"),
		Notify: func(s string) { sent = append(sent, s) }}
	// No attempt/finished stamps at all: no renewal ever ran, so
	// there is nothing to judge — and no alert.
	if err := w.CheckRenewal(); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 0 {
		t.Fatalf("无续期记录时不应告警: %q", sent)
	}
}
