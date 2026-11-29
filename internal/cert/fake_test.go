package cert

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// recordingLogger keeps messages for assertions.
type recordingLogger struct {
	infos  []string
	oks    []string
	warns  []string
	errors []string
}

func (l *recordingLogger) Info(msg string)  { l.infos = append(l.infos, msg) }
func (l *recordingLogger) OK(msg string)    { l.oks = append(l.oks, msg) }
func (l *recordingLogger) Warn(msg string)  { l.warns = append(l.warns, msg) }
func (l *recordingLogger) Error(msg string) { l.errors = append(l.errors, msg) }

func (l *recordingLogger) all() []string {
	var out []string
	out = append(out, l.infos...)
	out = append(out, l.oks...)
	out = append(out, l.warns...)
	out = append(out, l.errors...)
	return out
}

type execCall struct {
	name string
	args []string
}

func (c execCall) argv() string {
	return strings.Join(append([]string{c.name}, c.args...), " ")
}

// fakeExecutor records subprocess calls and answers from runFunc / lookPaths.
// No real subprocess is ever started.
type fakeExecutor struct {
	mu        sync.Mutex
	calls     []execCall
	lookPaths map[string]string // name -> path; absent means missing
	runFunc   func(name string, args ...string) (string, error)
}

func (f *fakeExecutor) Run(ctx context.Context, name string, args ...string) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, execCall{name, append([]string(nil), args...)})
	fn := f.runFunc
	f.mu.Unlock()
	if fn != nil {
		return fn(name, args...)
	}
	return "", nil
}

func (f *fakeExecutor) LookPath(name string) (string, error) {
	if p, ok := f.lookPaths[name]; ok {
		return p, nil
	}
	return "", fmt.Errorf("exec: %q not found", name)
}

func (f *fakeExecutor) argvList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		out = append(out, c.argv())
	}
	return out
}

func (f *fakeExecutor) called(name string, args ...string) bool {
	want := execCall{name, args}.argv()
	for _, got := range f.argvList() {
		if got == want {
			return true
		}
	}
	return false
}

func (f *fakeExecutor) calledPrefix(name string, args ...string) (string, bool) {
	prefix := execCall{name, args}.argv()
	for _, got := range f.argvList() {
		if got == prefix || strings.HasPrefix(got, prefix+" ") {
			return got, true
		}
	}
	return "", false
}

// standardRunFunc answers the subprocess calls a cert flow makes on a host
// with nftables: certbot/useradd/nft succeed, while `iptables -D` reports
// "nothing to delete" so CloseCertHTTPPort terminates, as on a real host.
func standardRunFunc(certbotOut string, certbotErr error) func(name string, args ...string) (string, error) {
	return func(name string, args ...string) (string, error) {
		switch name {
		case "certbot":
			return certbotOut, certbotErr
		case "iptables":
			return "", errors.New("exit status 1")
		default:
			return "", nil
		}
	}
}

// fakeServices records systemd operations without touching the host.
type fakeServices struct {
	mu       sync.Mutex
	active   map[string]bool
	starts   []string
	stops    []string
	restarts []string
}

func (f *fakeServices) IsActive(ctx context.Context, unit string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active[unit]
}

func (f *fakeServices) Start(ctx context.Context, unit string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, unit)
	f.active[unit] = true
	return nil
}

func (f *fakeServices) Stop(ctx context.Context, unit string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stops = append(f.stops, unit)
	f.active[unit] = false
	return nil
}

func (f *fakeServices) Restart(ctx context.Context, unit string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restarts = append(f.restarts, unit)
	f.active[unit] = true
	return nil
}

// testManager builds a Manager rooted at a temp dir with fake subprocesses,
// fake services and a no-op chown. Nothing it does touches the real host.
func testManager(t *testing.T) (*Manager, *fakeExecutor, *fakeServices, *recordingLogger, string) {
	t.Helper()
	root := t.TempDir()
	exec := &fakeExecutor{lookPaths: map[string]string{
		"certbot":  "/usr/bin/certbot",
		"nft":      "/usr/sbin/nft",
		"iptables": "/usr/sbin/iptables",
		"ss":       "/usr/bin/ss",
		"useradd":  "/usr/sbin/useradd",
		"ip":       "/usr/sbin/ip",
	}}
	svc := &fakeServices{active: map[string]bool{}}
	log := &recordingLogger{}
	m := &Manager{
		Config: Config{
			Domain:           "dns.example.com",
			PublicIP:         "203.0.113.7",
			ConfDir:          filepath.Join(root, "opt/5gpn/etc"),
			LiveBaseDir:      filepath.Join(root, "etc/letsencrypt/live"),
			MosdnsCertDir:    filepath.Join(root, "etc/mosdns/certs"),
			RenewalHooksDir:  filepath.Join(root, "etc/letsencrypt/renewal-hooks"),
			MosdnsDomainFile: filepath.Join(root, "etc/mosdns/.domain"),
			AuthHookPath:     filepath.Join(root, "usr/local/bin/5gpn-acme-auth-hook.sh"),
			CleanupHookPath:  filepath.Join(root, "usr/local/bin/5gpn-acme-cleanup-hook.sh"),
			GoBinary:         filepath.Join(root, "opt/5gpn/bin/5gpn-go"),
			RenewStatePath:   filepath.Join(root, "run/5gpn-cert-renew.state"),
			ChallengeDir:     filepath.Join(root, "run/5gpn/acme-challenges"),
			CertbotBinary:    "certbot",
			RenewalDir:       filepath.Join(root, "etc/letsencrypt/renewal"),
			WebrootDir:       filepath.Join(root, "var/lib/5gpn/acme"),
			StateDir:         filepath.Join(root, "var/lib/5gpn"),
		},
		Exec:     exec,
		Services: svc,
		Log:      log,
		// Default fake resolver: the domain resolves to the public IP, so
		// no test ever performs a real DNS lookup.
		Resolver: fakeResolver{ips: []net.IP{net.ParseIP("203.0.113.7")}},
		Chown:    func(string) error { return nil },
	}
	return m, exec, svc, log, root
}
