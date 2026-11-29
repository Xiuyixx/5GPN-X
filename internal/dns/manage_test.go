package dns

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestConfigureUpstreams(t *testing.T) {
	confDir := t.TempDir()
	mosdnsDir := t.TempDir()
	// A stale .remote_dns in the mosdns dir must lose to the env chain.
	writeFile(t, filepath.Join(mosdnsDir, ".remote_dns"), "9.9.9.9\n")
	env := map[string]string{"REMOTE_DNS": "1.1.1.1,8.8.8.8"}
	lookup := func(k string) string { return env[k] }
	res, err := ConfigureUpstreams(UpstreamOptions{ConfDir: confDir, MosdnsDir: mosdnsDir, LookupEnv: lookup})
	if err != nil {
		t.Fatal(err)
	}
	if !equalStrings(res.Remote, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Fatalf("remote = %v", res.Remote)
	}
	if !equalStrings(res.Local, DefaultLocalUpstreams) {
		t.Fatalf("local = %v, want defaults", res.Local)
	}
	for _, name := range []string{".remote_dns", ".overseas_dns", ".overseas_private_dns", ".overseas_public_dns"} {
		if got := readFile(t, filepath.Join(confDir, name)); got != "1.1.1.1 8.8.8.8\n" {
			t.Fatalf("%s = %q, want \"1.1.1.1 8.8.8.8\\n\"", name, got)
		}
	}
	// P7: .sniproxy_dns is retired with the sniproxy — it must no
	// longer be written.
	if _, err := os.Stat(filepath.Join(confDir, ".sniproxy_dns")); !os.IsNotExist(err) {
		t.Error(".sniproxy_dns must not be written any more")
	}
	if got := readFile(t, filepath.Join(confDir, ".local_dns")); got != "223.5.5.5 119.29.29.29\n" {
		t.Fatalf(".local_dns = %q", got)
	}

	// No env at all: the mosdns-dir file is the fallback, then defaults.
	confDir2, mosdnsDir2 := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(mosdnsDir2, ".remote_dns"), "9.9.9.9\n")
	writeFile(t, filepath.Join(mosdnsDir2, ".local_dns"), "114.114.114.114\n")
	res, err = ConfigureUpstreams(UpstreamOptions{ConfDir: confDir2, MosdnsDir: mosdnsDir2, LookupEnv: func(string) string { return "" }})
	if err != nil {
		t.Fatal(err)
	}
	if !equalStrings(res.Remote, []string{"9.9.9.9"}) || !equalStrings(res.Local, []string{"114.114.114.114"}) {
		t.Fatalf("file fallback = %+v", res)
	}

	// Invalid upstream is an error and writes nothing.
	if _, err := ConfigureUpstreams(UpstreamOptions{ConfDir: t.TempDir(), MosdnsDir: t.TempDir(), LookupEnv: func(k string) string {
		if k == "REMOTE_DNS" {
			return "tls://1.1.1.1"
		}
		return ""
	}}); err == nil {
		t.Fatal("scheme upstream must be rejected")
	}
}

func TestSetCustomDNS(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "5gpn-go.json")
	// A pre-existing config; a missing config file is an error,
	// never silently invented.
	writeFile(t, configPath, `{"dns":{"upstream":["1.1.1.1"],"local_upstream":["223.5.5.5"],"remote_upstream":["1.1.1.1"]}}`+"\n")
	applied := 0
	result, err := SetCustomDNS(CustomDNSOptions{
		ConfigPath: configPath,
		Remote:     "8.8.8.8, 1.1.1.1",
		Local:      "223.5.5.5 119.29.29.29",
		Apply:      func() error { applied++; return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if applied != 1 {
		t.Fatalf("Apply called %d times, want 1", applied)
	}
	if !equalStrings(result.Remote, []string{"8.8.8.8", "1.1.1.1"}) || !equalStrings(result.Local, []string{"223.5.5.5", "119.29.29.29"}) {
		t.Fatalf("result = %+v", result)
	}
	// The config file now holds the split + the merged race list
	// (domestic first, de-duplicated) that the pipeline reads.
	remote, local, err := ReadUpstreamsFromConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !equalStrings(remote, []string{"8.8.8.8", "1.1.1.1"}) {
		t.Fatalf("remote = %v", remote)
	}
	if !equalStrings(local, []string{"223.5.5.5", "119.29.29.29"}) {
		t.Fatalf("local = %v", local)
	}
	var raw struct {
		DNS struct {
			Upstream []string `json:"upstream"`
		} `json:"dns"`
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if !equalStrings(raw.DNS.Upstream, []string{"223.5.5.5", "119.29.29.29", "8.8.8.8", "1.1.1.1"}) {
		t.Fatalf("merged upstream = %v, want local-first race list", raw.DNS.Upstream)
	}
	// No dead state files are written any more.
	for _, name := range []string{".remote_dns", ".local_dns", "sniproxy.conf"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s must not be created", name)
		}
	}
	// Empty local keeps the existing local list.
	result, err = SetCustomDNS(CustomDNSOptions{
		ConfigPath: configPath,
		Remote:     "9.9.9.9",
		Apply:      func() error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !equalStrings(result.Local, []string{"223.5.5.5", "119.29.29.29"}) {
		t.Fatalf("empty local must keep the existing list, got %v", result.Local)
	}
	// A missing config file is an error, never silently invented.
	if _, err := SetCustomDNS(CustomDNSOptions{ConfigPath: filepath.Join(dir, "missing.json"), Remote: "8.8.8.8", Apply: func() error { return nil }}); err == nil {
		t.Fatal("missing config file must be an error")
	}
	if _, err := SetCustomDNS(CustomDNSOptions{ConfigPath: configPath, Remote: "", Apply: func() error { return nil }}); err == nil {
		t.Fatal("empty remote must be an error")
	}
}

func TestSetCustomDNSRollbackOnApplyFailure(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "5gpn-go.json")
	before := `{"dns":{"upstream":["1.1.1.1"],"local_upstream":["223.5.5.5"],"remote_upstream":["1.1.1.1"]}}` + "\n"
	writeFile(t, configPath, before)
	if _, err := SetCustomDNS(CustomDNSOptions{
		ConfigPath: configPath,
		Remote:     "8.8.8.8",
		Local:      "223.5.5.5",
		Apply:      func() error { return errors.New("apply boom") },
	}); err == nil {
		t.Fatal("apply failure must be reported")
	}
	if got := readFile(t, configPath); got != before {
		t.Fatalf("config after rollback = %q, want the previous bytes", got)
	}
}

func dotOpts(confDir, mosdnsDir string) DoTDomainOptions {
	return DoTDomainOptions{
		ConfDir:   confDir,
		MosdnsDir: mosdnsDir,
		Domain:    "dns.example.com",
		PublicIP:  "203.0.113.10",
		Resolve:   func(domain string) ([]string, error) { return []string{"203.0.113.10"}, nil },
		Apply:     func() error { return nil },
	}
}

func TestSetDoTDomain(t *testing.T) {
	confDir, mosdnsDir := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(confDir, ".domain"), "old.example.com\n")
	writeFile(t, filepath.Join(mosdnsDir, ".domain"), "old.example.com\n")
	writeFile(t, filepath.Join(confDir, ".cert_basename"), "old.example.com\n")
	certIssued := ""
	opts := dotOpts(confDir, mosdnsDir)
	opts.CertIssuer = func(domain string) error { certIssued = domain; return nil }
	if err := SetDoTDomain(opts); err != nil {
		t.Fatal(err)
	}
	if certIssued != "dns.example.com" {
		t.Fatalf("cert issued for %q", certIssued)
	}
	for _, dir := range []string{confDir, mosdnsDir} {
		if got := readFile(t, filepath.Join(dir, ".domain")); got != "dns.example.com\n" {
			t.Fatalf("%s/.domain = %q", dir, got)
		}
	}
	if _, err := os.Stat(filepath.Join(confDir, ".cert_basename")); !os.IsNotExist(err) {
		t.Fatal(".cert_basename must be removed after a domain change")
	}
	// Without a CertIssuer the non-force path refuses (cert is M8's job).
	if err := SetDoTDomain(dotOpts(t.TempDir(), t.TempDir())); err == nil {
		t.Fatal("SetDoTDomain without CertIssuer must fail")
	}
}

func TestSetDoTDomainRejectsUnresolved(t *testing.T) {
	confDir, mosdnsDir := t.TempDir(), t.TempDir()
	opts := dotOpts(confDir, mosdnsDir)
	opts.Resolve = func(domain string) ([]string, error) { return []string{"198.51.100.1"}, nil }
	opts.CertIssuer = func(domain string) error { return nil }
	if err := SetDoTDomain(opts); err == nil {
		t.Fatal("a domain that does not resolve to the public IP must be rejected")
	}
	if _, err := os.Stat(filepath.Join(confDir, ".domain")); !os.IsNotExist(err) {
		t.Fatal(".domain must not be written on rejection")
	}
	if err := SetDoTDomain(dotOpts(confDir, mosdnsDir)); err == nil {
		// dotOpts resolves correctly but has no CertIssuer: still an error.
		t.Fatal("missing CertIssuer must fail even when the domain resolves")
	}
}

func TestForceSetDoTDomain(t *testing.T) {
	confDir, mosdnsDir := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(confDir, ".domain"), "old.example.com\n")
	var warnings []string
	opts := dotOpts(confDir, mosdnsDir)
	opts.Force = true // (ForceSetDoTDomain sets this itself; kept for clarity)
	opts.Resolve = func(domain string) ([]string, error) { return []string{"198.51.100.1"}, nil }
	opts.OnWarn = func(s string) { warnings = append(warnings, s) }
	// No CertIssuer on purpose: force mode must not issue a certificate.
	if err := ForceSetDoTDomain(opts); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(confDir, ".domain")); got != "dns.example.com\n" {
		t.Fatalf(".domain = %q", got)
	}
	if len(warnings) != 2 {
		t.Fatalf("warnings = %v, want the unresolved-domain warning + the no-certificate warning", warnings)
	}
}

func TestSetDoTDomainRollbackOnApplyFailure(t *testing.T) {
	confDir, mosdnsDir := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(confDir, ".domain"), "old.example.com\n")
	writeFile(t, filepath.Join(mosdnsDir, ".domain"), "old.example.com\n")
	writeFile(t, filepath.Join(confDir, ".cert_basename"), "old.example.com\n")
	opts := dotOpts(confDir, mosdnsDir)
	opts.CertIssuer = func(domain string) error { return nil }
	opts.Apply = func() error { return errors.New("apply boom") }
	if err := SetDoTDomain(opts); err == nil {
		t.Fatal("apply failure must roll back the domain change")
	}
	for _, dir := range []string{confDir, mosdnsDir} {
		if got := readFile(t, filepath.Join(dir, ".domain")); got != "old.example.com\n" {
			t.Fatalf("%s/.domain = %q after rollback", dir, got)
		}
	}
	if got := readFile(t, filepath.Join(confDir, ".cert_basename")); got != "old.example.com\n" {
		t.Fatalf(".cert_basename = %q after rollback", got)
	}
}

func TestIsValidDomain(t *testing.T) {
	for _, d := range []string{"dns.example.com", "a-b.example-1.com"} {
		if !IsValidDomain(d) {
			t.Fatalf("%q must be valid", d)
		}
	}
	for _, d := range []string{"", "example", "-bad.com", "bad-.com", "a..b.com"} {
		if IsValidDomain(d) {
			t.Fatalf("%q must be invalid", d)
		}
	}
	// Note: the original cert.sh regex allows underscores inside a
	// label ([A-Za-z0-9_-]), so under_score.com is valid here.
	if !IsValidDomain("under_score.com") {
		t.Fatal("under_score.com must be valid per the original regex")
	}
}
