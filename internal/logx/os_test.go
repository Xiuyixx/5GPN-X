package logx

import (
	"strings"
	"testing"
)

func TestParseOSReleaseUbuntuDebian(t *testing.T) {
	for _, tc := range []struct {
		body string
		id   string
		ver  string
	}{
		{"ID=ubuntu\nVERSION_ID=\"22.04\"\n", "ubuntu", "22.04"},
		{"ID=debian\nVERSION_ID=12\n", "debian", "12"},
		{"# comment\nID='ubuntu'\nVERSION_ID='24.04'\n", "ubuntu", "24.04"},
		{"NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"22.04\"\nID_LIKE=debian\n", "ubuntu", "22.04"},
	} {
		info, err := ParseOSRelease(strings.NewReader(tc.body), false)
		if err != nil {
			t.Fatalf("body %q: %v", tc.body, err)
		}
		if info.ID != tc.id || info.VersionID != tc.ver || info.PackageManager != "apt-get" {
			t.Fatalf("body %q: got %+v", tc.body, info)
		}
	}
}

func TestParseOSReleaseRHELFamily(t *testing.T) {
	for _, id := range []string{"centos", "rhel", "rocky", "almalinux", "fedora"} {
		info, err := ParseOSRelease(strings.NewReader("ID="+id+"\nVERSION_ID=\"9\"\n"), true)
		if err != nil {
			t.Fatal(err)
		}
		if info.PackageManager != "dnf" {
			t.Fatalf("%s with dnf: pm = %q", id, info.PackageManager)
		}
		info, err = ParseOSRelease(strings.NewReader("ID="+id+"\nVERSION_ID=\"9\"\n"), false)
		if err != nil {
			t.Fatal(err)
		}
		if info.PackageManager != "yum" {
			t.Fatalf("%s without dnf: pm = %q", id, info.PackageManager)
		}
	}
}

func TestParseOSReleaseUnsupported(t *testing.T) {
	for _, body := range []string{
		"ID=arch\nVERSION_ID=\"rolling\"\n",
		"ID=opensuse-leap\nVERSION_ID=\"15.5\"\n",
		"VERSION_ID=\"22.04\"\n", // no ID at all
		"",
	} {
		if _, err := ParseOSRelease(strings.NewReader(body), false); err == nil {
			t.Fatalf("body %q: expected unsupported-OS error", body)
		} else if !strings.HasPrefix(err.Error(), "Unsupported OS:") {
			t.Fatalf("body %q: error = %q", body, err)
		}
	}
}

func TestParseOSReleaseMissingVersionIsOK(t *testing.T) {
	// The Shell version proceeds with an empty $VER when VERSION_ID is absent.
	info, err := ParseOSRelease(strings.NewReader("ID=debian\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	if info.ID != "debian" || info.VersionID != "" || info.PackageManager != "apt-get" {
		t.Fatalf("got %+v", info)
	}
}
