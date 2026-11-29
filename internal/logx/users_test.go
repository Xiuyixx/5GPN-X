package logx

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

// fakeUserAdmin records user operations without touching the host.
type fakeUserAdmin struct {
	existing    map[string]bool
	createErr   error
	shortErr    error
	created     []string // "system:<name>:<home>:<shell>:<noCreateHome>" or "short:<name>:<shell>"
	createCalls int
}

func (f *fakeUserAdmin) Exists(name string) bool { return f.existing[name] }

func (f *fakeUserAdmin) CreateSystemUser(name, homeDir, shell string, noCreateHome bool) error {
	f.createCalls++
	f.created = append(f.created, "system:"+name+":"+homeDir+":"+shell+":"+boolStr(noCreateHome))
	if f.createErr != nil {
		return f.createErr
	}
	if f.existing == nil {
		f.existing = map[string]bool{}
	}
	f.existing[name] = true
	return nil
}

func (f *fakeUserAdmin) CreateSystemUserShort(name, shell string) error {
	f.created = append(f.created, "short:"+name+":"+shell)
	if f.shortErr != nil {
		return f.shortErr
	}
	if f.existing == nil {
		f.existing = map[string]bool{}
	}
	f.existing[name] = true
	return nil
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func TestEnsureProxyUserAlreadyExists(t *testing.T) {
	admin := &fakeUserAdmin{existing: map[string]bool{ProxyUser: true}}
	var out bytes.Buffer
	EnsureProxyUser(admin, New(&out, &out, false))
	if admin.createCalls != 0 || len(admin.created) != 0 {
		t.Fatalf("created = %v", admin.created)
	}
	if out.Len() != 0 {
		t.Fatalf("log = %q", out.String())
	}
}

func TestEnsureProxyUserCreatesSystemUser(t *testing.T) {
	admin := &fakeUserAdmin{}
	var out bytes.Buffer
	EnsureProxyUser(admin, New(&out, &out, false))
	if len(admin.created) != 1 || admin.created[0] != "system:pxout::/usr/sbin/nologin:true" {
		t.Fatalf("created = %v", admin.created)
	}
	if out.Len() != 0 {
		t.Fatalf("log = %q", out.String())
	}
}

func TestEnsureProxyUserFallsBackOnFailure(t *testing.T) {
	admin := &fakeUserAdmin{createErr: errors.New("useradd --system failed")}
	var out bytes.Buffer
	EnsureProxyUser(admin, New(&out, &out, false))
	// First attempt fails, fallback runs and succeeds, so no warning.
	if len(admin.created) != 2 || admin.created[1] != "short:pxout:/sbin/nologin" {
		t.Fatalf("created = %v", admin.created)
	}
	if out.Len() != 0 {
		t.Fatalf("log = %q", out.String())
	}
}

func TestEnsureProxyUserWarnsWhenBothFail(t *testing.T) {
	admin := &fakeUserAdmin{
		createErr: errors.New("system failed"),
		shortErr:  errors.New("fallback failed"),
	}
	var out bytes.Buffer
	EnsureProxyUser(admin, New(&out, &out, false))
	if !strings.Contains(out.String(), "Could not create egress user pxout") {
		t.Fatalf("log = %q", out.String())
	}
}

func TestEnsureMosdnsUser(t *testing.T) {
	admin := &fakeUserAdmin{existing: map[string]bool{MosdnsUser: true}}
	if err := EnsureMosdnsUser(admin, New(&bytes.Buffer{}, &bytes.Buffer{}, false)); err != nil {
		t.Fatal(err)
	}
	if len(admin.created) != 0 {
		t.Fatalf("created = %v", admin.created)
	}

	admin = &fakeUserAdmin{}
	if err := EnsureMosdnsUser(admin, New(&bytes.Buffer{}, &bytes.Buffer{}, false)); err != nil {
		t.Fatal(err)
	}
	if len(admin.created) != 1 || admin.created[0] != "system:mosdns:/etc/mosdns:/usr/sbin/nologin:false" {
		t.Fatalf("created = %v", admin.created)
	}
}

func TestEnsureMosdnsUserCreateError(t *testing.T) {
	admin := &fakeUserAdmin{createErr: errors.New("useradd failed")}
	if err := EnsureMosdnsUser(admin, New(&bytes.Buffer{}, &bytes.Buffer{}, false)); err == nil {
		t.Fatal("expected error")
	}
}

func TestCheckRootMatchesEUID(t *testing.T) {
	var out, errOut bytes.Buffer
	err := CheckRoot(New(&out, &errOut, false))
	if os.Geteuid() == 0 {
		if err != nil {
			t.Fatalf("root: err = %v", err)
		}
	} else {
		if err == nil {
			t.Fatal("non-root: expected error")
		}
		if !strings.Contains(errOut.String(), "This script must be run as root (use sudo)") {
			t.Fatalf("stderr = %q", errOut.String())
		}
	}
}
