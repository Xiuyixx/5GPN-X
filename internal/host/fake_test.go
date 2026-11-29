package host

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// errFakeExit1 is the fake executor's non-zero exit, mirroring a shell
// command failing (e.g. `iptables -C` on a missing rule).
var errFakeExit1 = errors.New("exit status 1")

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

func (l *recordingLogger) has(substr string) bool {
	for _, m := range l.all() {
		if strings.Contains(m, substr) {
			return true
		}
	}
	return false
}

type execCall struct {
	name  string
	args  []string
	stdin string
}

func (c execCall) argv() string {
	return strings.Join(append([]string{c.name}, c.args...), " ")
}

// fakeExecutor records subprocess calls and answers from runFunc /
// lookPaths. No real subprocess is ever started.
type fakeExecutor struct {
	mu        sync.Mutex
	calls     []execCall
	lookPaths map[string]string // name -> path; absent means missing
	runFunc   func(name string, args ...string) (string, error)
}

func (f *fakeExecutor) Run(ctx context.Context, name string, args ...string) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, execCall{name: name, args: append([]string(nil), args...)})
	fn := f.runFunc
	f.mu.Unlock()
	if fn != nil {
		return fn(name, args...)
	}
	return "", nil
}

func (f *fakeExecutor) RunStdin(ctx context.Context, name string, stdin io.Reader, args ...string) (string, error) {
	data, _ := io.ReadAll(stdin)
	f.mu.Lock()
	f.calls = append(f.calls, execCall{name: name, args: append([]string(nil), args...), stdin: string(data)})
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
	want := execCall{name: name, args: args}.argv()
	for _, got := range f.argvList() {
		if got == want {
			return true
		}
	}
	return false
}

// fakeFileInfo implements os.FileInfo for fakeFS entries.
type fakeFileInfo struct {
	name  string
	size  int64
	mode  os.FileMode
	isDir bool
}

func (i fakeFileInfo) Name() string      { return filepath.Base(i.name) }
func (i fakeFileInfo) Size() int64       { return i.size }
func (i fakeFileInfo) Mode() os.FileMode { return i.mode }
func (i fakeFileInfo) ModTime() time.Time {
	return time.Time{}
}
func (i fakeFileInfo) IsDir() bool { return i.isDir }
func (i fakeFileInfo) Sys() any    { return nil }

type fakeFile struct {
	data    []byte
	mode    os.FileMode
	isDir   bool
	symlink bool
}

// fakeFS is an in-memory Filesystem. No test ever writes /etc or /proc.
type fakeFS struct {
	mu      sync.Mutex
	files   map[string]*fakeFile
	tempSeq int
}

func newFakeFS() *fakeFS {
	return &fakeFS{files: map[string]*fakeFile{}}
}

func (f *fakeFS) put(path, content string, perm os.FileMode) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mkdirAllLocked(filepath.Dir(path))
	f.files[path] = &fakeFile{data: []byte(content), mode: perm}
}

func (f *fakeFS) mkdirAllLocked(path string) {
	for p := path; p != "" && p != "." && p != "/"; p = filepath.Dir(p) {
		if _, ok := f.files[p]; !ok {
			f.files[p] = &fakeFile{mode: os.ModeDir | 0o755, isDir: true}
		}
	}
	if _, ok := f.files["/"]; !ok {
		f.files["/"] = &fakeFile{mode: os.ModeDir | 0o755, isDir: true}
	}
}

func (f *fakeFS) ReadFile(name string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.files[name]
	if !ok || e.isDir {
		return nil, fmt.Errorf("open %s: no such file", name)
	}
	return append([]byte(nil), e.data...), nil
}

func (f *fakeFS) WriteFile(name string, data []byte, perm os.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mkdirAllLocked(filepath.Dir(name))
	f.files[name] = &fakeFile{data: append([]byte(nil), data...), mode: perm}
	return nil
}

func (f *fakeFS) AppendFile(name string, data []byte, perm os.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e, ok := f.files[name]; ok && !e.isDir {
		e.data = append(e.data, data...)
		return nil
	}
	f.mkdirAllLocked(filepath.Dir(name))
	f.files[name] = &fakeFile{data: append([]byte(nil), data...), mode: perm}
	return nil
}

func (f *fakeFS) MkdirAll(path string, perm os.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mkdirAllLocked(path)
	if e, ok := f.files[path]; ok {
		e.isDir = true
		return nil
	}
	f.files[path] = &fakeFile{mode: os.ModeDir | perm, isDir: true}
	return nil
}

func (f *fakeFS) Stat(name string) (os.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.files[name]
	if !ok {
		return nil, fmt.Errorf("stat %s: no such file", name)
	}
	return fakeFileInfo{name: name, size: int64(len(e.data)), mode: e.mode, isDir: e.isDir}, nil
}

func (f *fakeFS) Lstat(name string) (os.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.files[name]
	if !ok {
		return nil, fmt.Errorf("lstat %s: no such file", name)
	}
	mode := e.mode
	if e.symlink {
		mode |= os.ModeSymlink
	}
	return fakeFileInfo{name: name, size: int64(len(e.data)), mode: mode, isDir: e.isDir}, nil
}

func (f *fakeFS) Rename(oldpath, newpath string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.files[oldpath]
	if !ok {
		return fmt.Errorf("rename %s: no such file", oldpath)
	}
	delete(f.files, oldpath)
	f.files[newpath] = e
	return nil
}

func (f *fakeFS) Remove(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.files, name)
	return nil
}

func (f *fakeFS) TempFile(dir, pattern string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tempSeq++
	name := strings.Replace(pattern, "*", fmt.Sprintf("%06d", f.tempSeq), 1)
	path := filepath.Join(dir, name)
	f.mkdirAllLocked(dir)
	f.files[path] = &fakeFile{mode: 0o600}
	return path, nil
}

func (f *fakeFS) read(t *testing.T, path string) string {
	t.Helper()
	data, err := f.ReadFile(path)
	if err != nil {
		t.Fatalf("fakeFS read %s: %v", path, err)
	}
	return string(data)
}

func (f *fakeFS) exists(path string) bool {
	_, err := f.Stat(path)
	return err == nil
}

// fakeCertHTTP records the cert HTTP-01 open/close delegation.
type fakeCertHTTP struct {
	opens  int
	closes int
	err    error
}

func (f *fakeCertHTTP) OpenCertHTTPPort(ctx context.Context) error {
	f.opens++
	return f.err
}

func (f *fakeCertHTTP) CloseCertHTTPPort(ctx context.Context) {
	f.closes++
}

// testManager builds a Manager rooted at fake paths with a fake executor
// and filesystem. Nothing it does touches the real host.
func testManager(t *testing.T) (*Manager, *fakeExecutor, *fakeFS, *recordingLogger) {
	t.Helper()
	exec := &fakeExecutor{lookPaths: map[string]string{
		"nft":              "/usr/sbin/nft",
		"iptables":         "/usr/sbin/iptables",
		"iptables-save":    "/usr/sbin/iptables-save",
		"iptables-restore": "/usr/sbin/iptables-restore",
		"systemctl":        "/usr/bin/systemctl",
		"sshd":             "/usr/sbin/sshd",
		"ss":               "/usr/bin/ss",
		"sysctl":           "/usr/sbin/sysctl",
		"modprobe":         "/usr/sbin/modprobe",
		"useradd":          "/usr/sbin/useradd",
		"id":               "/usr/bin/id",
	}}
	fs := newFakeFS()
	log := &recordingLogger{}
	m := &Manager{
		Config: Config{
			SysctlFile:       "/etc/sysctl.d/99-5gpn.conf",
			SysctlConf:       "/etc/sysctl.conf",
			ModulesLoadFile:  "/etc/modules-load.d/5gpn-net.conf",
			LimitsFile:       "/etc/security/limits.conf",
			THPUnitFile:      "/etc/systemd/system/disable-transparent-huge-pages.service",
			JournaldFile:     "/etc/systemd/journald.conf.d/99-5gpn.conf",
			ExitNFTFile:      "/etc/5gpn/pgw-exit.nft",
			NFTConf:          "/etc/nftables.conf",
			IPTRules:         "/etc/iptables.rules",
			FirewallMarkFile: "/etc/5gpn/.firewall-managed",
			AutoAllowScript:  "/usr/local/bin/5gpn-fw-allow.sh",
			AutoAllowUnit:    "/etc/systemd/system/5gpn-firewall-allow.service",
			BBRControlFile:   "/proc/sys/net/ipv4/tcp_available_congestion_control",
			MemInfoFile:      "/proc/meminfo",
		}.withDefaults(),
		Exec: exec,
		FS:   fs,
		Log:  log,
		LookupEnv: func(string) (string, bool) {
			return "", false
		},
	}
	return m, exec, fs, log
}
