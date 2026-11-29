// Temporary ACME http-01 challenge responder.
//
// On a fresh install the Gateway does not exist yet (the certificate
// stage runs before the Gateway binary and unit are deployed), so
// nothing listens on :80 — but certbot must still validate over
// http-01 through the Gateway's mechanism, never through a
// standalone certbot server: a standalone issuance persists
// `authenticator = standalone` into the renewal config, and the
// certbot.timer renewal then fails forever because :80 is
// permanently owned by the Gateway (N4). The responder below is
// the bridge: for the few seconds certbot runs, this process
// answers /.well-known/acme-challenge/<token> from exactly the
// spool directory the Gateway serves in production
// (Config.ChallengeDir), so certbot runs with --manual +
// --manual-auth-hook/--manual-cleanup-hook and persists that
// Gateway path into the renewal config. Once the Gateway is up,
// Install never starts it (the Gateway owns :80 instead).
package cert

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// acmeTokenPattern is the token alphabet certbot and the Gateway
// both enforce ([A-Za-z0-9_-]); anything else can never name a
// spool file and is answered 404.
var acmeTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// challengeHandler serves ACME http-01 responses from spoolDir:
// GET /.well-known/acme-challenge/<token> returns the file
// <spoolDir>/<token> verbatim (the key authorization the
// --manual-auth-hook published), 404 for anything else. It binds
// no other path and never serves directory listings.
func challengeHandler(spoolDir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.URL.Path, "/.well-known/acme-challenge/")
		if !ok || token == "" || strings.Contains(token, "/") || !acmeTokenPattern.MatchString(token) {
			http.NotFound(w, r)
			return
		}
		data, err := os.ReadFile(filepath.Join(spoolDir, token))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if keyAuth := strings.TrimSpace(string(data)); keyAuth != "" {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(keyAuth))
			return
		}
		http.NotFound(w, r)
	})
}

// serveTempChallengeResponder listens on addr (":80" in production)
// and answers ACME http-01 challenges from spoolDir until
// shutdown is called. The listener is returned so the caller can
// report the actual address when addr asked for an ephemeral port
// (tests). A bind failure is returned as an error: the caller must
// never fall back to a standalone certbot server, which would
// re-poison the renewal config (N4).
func serveTempChallengeResponder(addr, spoolDir string) (shutdown func(), err error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("temporary ACME challenge responder cannot listen on %s (the Gateway is not running yet and nothing may answer the http-01 challenge): %w", addr, err)
	}
	srv := &http.Server{Handler: challengeHandler(spoolDir)}
	go func() { _ = srv.Serve(ln) }()
	return func() { _ = srv.Close() }, nil
}
