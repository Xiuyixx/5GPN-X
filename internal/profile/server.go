// HTTP service for the iOS DoT configuration profile.
//
// This is the Go replacement for lib/ios-http.py. Behaviour is kept
// identical to the original:
//
//   - Routes: /ios-dot.mobileconfig (application/x-apple-aspen-config),
//     / and /index.html (text/html; charset=utf-8); anything else is 404.
//   - Static files are served from WWW_DIR (default /opt/5gpn/www).
//   - Only GET is accepted; any other method gets 400 "bad request\n".
//   - A missing file on a known route is 404 "not found\n", same as an
//     unknown route.
//
// Socket activation: in production systemd runs one instance per
// connection (5gpn-ios-profile.socket, Accept=yes, StandardInput=socket),
// so stdin/stdout IS the client socket. ServeStdio serves exactly one
// request over a reader/writer pair and then returns, mirroring the
// original's one-shot process. The same Server also supports ordinary
// listen mode (ListenAndServe / ServeListener) for standalone use and
// testing.
//
// The listen port (:8111) lives in the systemd socket unit
// (ListenStream=0.0.0.0:8111); this package deliberately does not hardcode
// a listen address. Listen mode takes the address from its caller (or from
// the PGW_IOS_PROFILE_LISTEN environment variable via ConfigFromEnv).
package profile

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultWWWDir is the directory static files are served from when no
// other directory is configured. It matches WWW_DIR in install.sh and
// lib/ios-http.py.
const DefaultWWWDir = "/opt/5gpn/www"

// MobileConfigContentType is the Content-Type served for the profile,
// unchanged from ios-http.py.
const MobileConfigContentType = "application/x-apple-aspen-config"

// IndexContentType is the Content-Type served for / and /index.html,
// unchanged from ios-http.py.
const IndexContentType = "text/html; charset=utf-8"

// DefaultTimeout bounds one inetd-style connection, matching the
// original's SIGALRM(10): a stalled or half-open connection never lingers
// as a live process.
const DefaultTimeout = 10 * time.Second

// route maps a request path to the static file served for it and its
// Content-Type. The file names are fixed constants, never derived from
// the request path, so there is no directory-traversal surface.
var routes = map[string]struct {
	file        string
	contentType string
}{
	"/ios-dot.mobileconfig": {"ios-dot.mobileconfig", MobileConfigContentType},
	"/":                     {"index.html", IndexContentType},
	"/index.html":           {"index.html", IndexContentType},
}

// Server is an iOS profile HTTP server serving static files from WWWDir.
type Server struct {
	// WWWDir is the directory static files are read from.
	// Empty means DefaultWWWDir.
	WWWDir string

	// Timeout bounds a single inetd-style connection (ServeStdio).
	// Zero means DefaultTimeout.
	Timeout time.Duration
}

// New returns a Server serving static files from wwwDir.
// An empty wwwDir means DefaultWWWDir, unless the WWW_DIR environment
// variable is set (same precedence as ios-http.py: env wins over the
// default, an explicit argument wins over env).
func New(wwwDir string) *Server {
	if wwwDir == "" {
		wwwDir = os.Getenv("WWW_DIR")
	}
	if wwwDir == "" {
		wwwDir = DefaultWWWDir
	}
	return &Server{WWWDir: wwwDir}
}

// NewFromEnv returns a Server configured from the environment:
// WWW_DIR for the static directory (default /opt/5gpn/www).
func NewFromEnv() *Server { return New("") }

func (s *Server) wwwDir() string {
	if s.WWWDir != "" {
		return s.WWWDir
	}
	return DefaultWWWDir
}

func (s *Server) timeout() time.Duration {
	if s.Timeout > 0 {
		return s.Timeout
	}
	return DefaultTimeout
}

// Handler returns the HTTP handler serving the profile routes.
// It is shared by listen mode and inetd mode, so both behave identically.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.serve)
	return mux
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	// Original: anything but GET is "400 Bad Request" with body
	// "bad request\n".
	if r.Method != http.MethodGet {
		writeText(w, http.StatusBadRequest, "bad request\n")
		return
	}
	// r.URL.Path already excludes the query string, matching the
	// original's split("?", 1)[0].
	route, ok := routes[r.URL.Path]
	if !ok {
		writeText(w, http.StatusNotFound, "not found\n")
		return
	}
	body, err := os.ReadFile(filepath.Join(s.wwwDir(), route.file))
	if err != nil {
		// Original: a missing file on a known route is 404, same as an
		// unknown route.
		writeText(w, http.StatusNotFound, "not found\n")
		return
	}
	// The original always sent "Connection: close" (one request per
	// process under socket activation). Keep it in listen mode too so
	// both modes behave identically.
	w.Header().Set("Content-Type", route.contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// writeText writes a plain-text response with an exact body and no
// charset suffix, matching the original's hand-written responses.
func writeText(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("Connection", "close")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// ServeListener serves on an already-open listener until it is closed.
func (s *Server) ServeListener(l net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: s.timeout(),
	}
	err := srv.Serve(l)
	if err != nil && isListenerClosedErr(err) {
		return nil
	}
	return err
}

// isListenerClosedErr reports whether err is just the listener having
// been closed (the normal way to stop Serve/ServeListener).
func isListenerClosedErr(err error) bool {
	return errors.Is(err, http.ErrServerClosed) ||
		errors.Is(err, net.ErrClosed) ||
		strings.Contains(err.Error(), "use of closed network connection")
}

// ListenAndServe listens on addr (for example "127.0.0.1:8111") and serves
// until the listener is closed. The address is supplied by the caller;
// this package has no default listen address because in production the
// port comes from the systemd socket unit.
func (s *Server) ListenAndServe(addr string) error {
	if addr == "" {
		return fmt.Errorf("profile: no listen address: pass an address or run under systemd socket activation")
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.ServeListener(l)
}

// ServeStdio serves exactly one HTTP request with r as the request stream
// and w as the response stream, then returns. It is the inetd-style mode:
// under systemd socket activation (Accept=yes, StandardInput=socket)
// stdin/stdout is the client socket, so call it as
// ServeStdio(os.Stdin, os.Stdout) — see ServeStdioFiles. If no complete
// request arrives within the timeout, it returns nil, matching the
// original's SIGALRM(10) exit.
func (s *Server) ServeStdio(r io.Reader, w io.Writer) error {
	conn := newStdioConn(r, w)
	ln := newOneShotListener(conn)
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: s.timeout(),
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	select {
	case err := <-errCh:
		if err != nil && !isListenerClosedErr(err) {
			return err
		}
		return nil
	case <-time.After(s.timeout()):
		// Stalled/half-open connection: stop serving, like SIGALRM.
		_ = ln.Close()
		<-errCh
		return nil
	}
}

// ServeStdioFiles is ServeStdio over the process stdin/stdout, the exact
// shape systemd socket activation (Accept=yes) provides.
func (s *Server) ServeStdioFiles() error {
	return s.ServeStdio(os.Stdin, os.Stdout)
}

// Mode selects how Run serves.
type Mode string

const (
	// ModeAuto picks inetd mode when stdin is a socket (systemd socket
	// activation), otherwise listen mode.
	ModeAuto Mode = ""
	// ModeInetd forces ServeStdio(os.Stdin, os.Stdout).
	ModeInetd Mode = "inetd"
	// ModeListen forces ListenAndServe(ListenAddr).
	ModeListen Mode = "listen"
)

// Config drives Run.
type Config struct {
	// WWWDir overrides the static directory (default /opt/5gpn/www,
	// WWW_DIR env var wins over the default, as in New).
	WWWDir string
	// Mode selects inetd vs listen; empty means auto-detect.
	Mode Mode
	// ListenAddr is the address for listen mode (for example ":8111").
	// It is never defaulted: in production the port is owned by the
	// systemd socket unit, not by this service.
	ListenAddr string
	// Timeout bounds one inetd-style connection (zero: DefaultTimeout).
	Timeout time.Duration
}

// ConfigFromEnv builds a Config from the environment:
//
//	WWW_DIR                 static directory (default /opt/5gpn/www)
//	PGW_IOS_PROFILE_INETD   "1"/"true" forces inetd mode,
//	                        "0"/"false" forces listen mode,
//	                        unset means auto-detect stdin
//	PGW_IOS_PROFILE_LISTEN  listen address for listen mode
func ConfigFromEnv() Config {
	cfg := Config{WWWDir: os.Getenv("WWW_DIR"), ListenAddr: os.Getenv("PGW_IOS_PROFILE_LISTEN")}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PGW_IOS_PROFILE_INETD"))) {
	case "1", "true", "yes":
		cfg.Mode = ModeInetd
	case "0", "false", "no":
		cfg.Mode = ModeListen
	}
	return cfg
}

// Run serves according to cfg: inetd mode when cfg.Mode is ModeInetd or
// (auto-detect) stdin is a socket, otherwise listen mode on
// cfg.ListenAddr. Listen mode without an address is an error.
func (s *Server) Run(cfg Config) error {
	if cfg.WWWDir != "" {
		s.WWWDir = cfg.WWWDir
	}
	if cfg.Timeout > 0 {
		s.Timeout = cfg.Timeout
	}
	mode := cfg.Mode
	if mode == ModeAuto {
		if stdinIsSocket(os.Stdin) {
			mode = ModeInetd
		} else {
			mode = ModeListen
		}
	}
	switch mode {
	case ModeInetd:
		return s.ServeStdioFiles()
	case ModeListen:
		return s.ListenAndServe(cfg.ListenAddr)
	default:
		return fmt.Errorf("profile: unknown mode %q", mode)
	}
}

// stdinIsSocket reports whether f is a socket, which is how systemd
// socket activation with Accept=yes presents the accepted connection
// on stdin.
func stdinIsSocket(f *os.File) bool {
	if f == nil {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeSocket != 0
}

// stdioConn adapts a reader/writer pair to net.Conn so net/http can serve
// a single connection over stdin/stdout.
type stdioConn struct {
	r       io.Reader
	w       io.Writer
	onClose func()
	once    sync.Once
}

func newStdioConn(r io.Reader, w io.Writer) *stdioConn {
	return &stdioConn{r: r, w: w}
}

func (c *stdioConn) Read(b []byte) (int, error)  { return c.r.Read(b) }
func (c *stdioConn) Write(b []byte) (int, error) { return c.w.Write(b) }
func (c *stdioConn) Close() error {
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return nil
}
func (c *stdioConn) LocalAddr() net.Addr  { return stdioAddr{} }
func (c *stdioConn) RemoteAddr() net.Addr { return stdioAddr{} }

// Deadlines are delegated to the underlying stream when it supports
// them. This is not optional: net/http aborts a connection's pending
// background read by setting a read deadline in the past and waiting
// for the read to fail (connReader.abortPendingRead, called from
// finishRequest). If deadlines were swallowed here, a served
// connection would never finish and ServeStdio would hang until its
// timeout. In production stdin/stdout is a socket, which supports
// deadlines; os.Pipe ends support them too.
func (c *stdioConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *stdioConn) SetReadDeadline(t time.Time) error {
	if d, ok := c.r.(interface{ SetReadDeadline(time.Time) error }); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}

func (c *stdioConn) SetWriteDeadline(t time.Time) error {
	if d, ok := c.w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return d.SetWriteDeadline(t)
	}
	return nil
}

type stdioAddr struct{}

func (stdioAddr) Network() string { return "stdio" }
func (stdioAddr) String() string  { return "stdio" }

// oneShotListener yields exactly one connection, then blocks until
// closed. Closing the served connection (which net/http does after the
// response, because the handler sends "Connection: close") closes the
// listener, so Serve returns after the single request.
type oneShotListener struct {
	conn   *stdioConn
	served sync.Once
	done   chan struct{}
	closed sync.Once
}

func newOneShotListener(conn *stdioConn) *oneShotListener {
	l := &oneShotListener{conn: conn, done: make(chan struct{})}
	conn.onClose = func() { l.Close() }
	return l
}

func (l *oneShotListener) Accept() (net.Conn, error) {
	first := false
	l.served.Do(func() { first = true })
	if first {
		return l.conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneShotListener) Close() error {
	l.closed.Do(func() { close(l.done) })
	return nil
}

func (l *oneShotListener) Addr() net.Addr { return l.conn.LocalAddr() }
