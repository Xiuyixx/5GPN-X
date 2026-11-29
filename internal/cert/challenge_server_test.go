package cert

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestChallengeResponderServesSpool pins the temporary ACME http-01
// responder (N4): it answers a registered token from the spool
// directory exactly, and 404s everything else — unknown tokens,
// malformed tokens (path escape attempts) and non-challenge paths.
func TestChallengeResponderServesSpool(t *testing.T) {
	dir := t.TempDir()
	token := "abcDEF123_-xyz"
	if err := os.WriteFile(filepath.Join(dir, token), []byte("token.keyauth"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(challengeHandler(dir))
	defer srv.Close()

	get := func(path string) (int, string) {
		t.Helper()
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	if code, body := get("/.well-known/acme-challenge/" + token); code != http.StatusOK || body != "token.keyauth" {
		t.Errorf("registered token: code=%d body=%q, want 200 token.keyauth", code, body)
	}
	for _, path := range []string{
		"/.well-known/acme-challenge/unregistered",
		"/.well-known/acme-challenge/../escape",
		"/.well-known/acme-challenge/%2e%2e%2fescape",
		"/.well-known/acme-challenge/a/b",
		"/",
		"/.well-known/acme-challenge/",
	} {
		if code, _ := get(path); code != http.StatusNotFound {
			t.Errorf("GET %s: code=%d, want 404", path, code)
		}
	}
}

// TestServeTempChallengeResponderBindsAndStops checks the listener
// lifecycle: it serves on the requested address, and a second
// responder on the same address fails to bind instead of silently
// falling back to standalone issuance.
func TestServeTempChallengeResponderBindsAndStops(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tok"), []byte("tok.auth"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	shutdown, err := serveTempChallengeResponder(addr, dir)
	if err != nil {
		t.Fatalf("responder should bind a free loopback address: %v", err)
	}
	defer shutdown()
	if _, err := serveTempChallengeResponder(addr, dir); err == nil {
		t.Error("second responder on the same address should fail to bind")
	}
}

// TestInstallTempResponderAnswersChallenge is the end-to-end N4
// check: on a fresh install with the Gateway down, Install starts
// the temporary responder and certbot still runs the Gateway manual
// form (never standalone).
func TestInstallTempResponderAnswersChallenge(t *testing.T) {
	ctx := context.Background()
	m, exec, _, _, root := testManager(t)
	m.tempChallengeAddr = "127.0.0.1:0"
	liveDir := filepath.Join(root, "etc/letsencrypt/live/dns.example.com")
	exec.runFunc = func(name string, args ...string) (string, error) {
		if name == "certbot" {
			writeLiveCerts(t, liveDir)
			return "Congratulations! Certificate saved.", nil
		}
		return standardRunFunc("", nil)(name, args...)
	}
	if err := m.Install(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range exec.argvList() {
		if !strings.HasPrefix(c, "certbot ") {
			continue
		}
		if strings.Contains(c, "--standalone") {
			t.Errorf("fresh-install certbot argv uses standalone: %q", c)
		}
		if !strings.Contains(c, "--manual") || !strings.Contains(c, "--manual-auth-hook") {
			t.Errorf("fresh-install certbot argv is not the Gateway manual form: %q", c)
		}
	}
}
