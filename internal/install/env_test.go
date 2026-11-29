package install

import (
	"strings"
	"testing"
)

func envLookup(m map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		v, ok := m[name]
		return v, ok
	}
}

func mustEnv(t *testing.T, m map[string]string) Env {
	t.Helper()
	env, err := FromEnv(envLookup(m))
	if err != nil {
		t.Fatalf("FromEnv(%v) = %v", m, err)
	}
	return env
}

func TestFromEnvDefaults(t *testing.T) {
	env := mustEnv(t, map[string]string{"DOMAIN": "example.com"})
	if env.Domain != "example.com" {
		t.Fatalf("Domain = %q", env.Domain)
	}
	if got := strings.Join(env.RemoteDNS, ","); got != "1.1.1.1,8.8.8.8,9.9.9.9" {
		t.Errorf("RemoteDNS default = %q", got)
	}
	if got := strings.Join(env.LocalDNS, ","); got != "101.226.4.6,218.30.118.6,180.76.76.76,119.29.29.29" {
		t.Errorf("LocalDNS default = %q", got)
	}
	if err := env.Validate(); err != nil {
		t.Errorf("Validate() = %v", err)
	}
	if got := env.EmailOrDefault(); got != "admin@example.com" {
		t.Errorf("EmailOrDefault() = %q", got)
	}
}

func TestFromEnvOverrides(t *testing.T) {
	env := mustEnv(t, map[string]string{
		"DOMAIN":        "dns.example.org",
		"EMAIL":         "ops@example.org",
		"REMOTE_DNS":    "1.0.0.1, 8.8.4.4",
		"LOCAL_DNS":     "114.114.114.114",
		"TG_BOT_TOKEN":  "123:abc",
		"TG_ADMIN_IDS":  "111;222",
		"FIREWALL_MODE": "auto",
		"PGW_TUNING":    "performance",
		"LOWMEM":        "1",
		// U6: the retired MIHOMO_*/MOSDNS_* variables are ignored
		// outright — they must not error and must not be recorded.
		"MIHOMO_VERSION": "1.19.27",
		"MOSDNS_VERSION": "5.3.3",
		"MIHOMO_MTU":     "1500",
		"MIHOMO_STACK":   "system",
	})
	if env.EmailOrDefault() != "ops@example.org" {
		t.Errorf("EmailOrDefault() = %q", env.EmailOrDefault())
	}
	if got := strings.Join(env.RemoteDNS, ","); got != "1.0.0.1,8.8.4.4" {
		t.Errorf("RemoteDNS = %q", got)
	}
	if env.TgBotToken != "123:abc" || env.TgAdminIDs != "111;222" {
		t.Errorf("telegram = %q %q", env.TgBotToken, env.TgAdminIDs)
	}
	if env.LowMem != "1" || !env.LowMemSet || env.FirewallMode != "auto" || env.Tuning != "performance" {
		t.Errorf("lowmem/firewall/tuning = %q/%v/%q/%q", env.LowMem, env.LowMemSet, env.FirewallMode, env.Tuning)
	}
	if err := env.Validate(); err != nil {
		t.Errorf("Validate() = %v", err)
	}
}

func TestFromEnvValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		vars map[string]string
	}{
		{"missing domain", map[string]string{}},
		{"bad firewall mode", map[string]string{"DOMAIN": "example.com", "FIREWALL_MODE": "open"}},
		{"bad tuning", map[string]string{"DOMAIN": "example.com", "PGW_TUNING": "turbo"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, err := FromEnv(envLookup(tc.vars))
			if err != nil {
				return // parse-time error is also a rejection
			}
			if err := env.Validate(); err == nil {
				t.Error("Validate() = nil, want an error")
			}
		})
	}
}

func TestFromEnvIgnoresRetiredMihomoVars(t *testing.T) {
	// The retired MIHOMO_*/MOSDNS_* variables are ignored: they
	// must not error and must not change the parsed environment.
	env := mustEnv(t, map[string]string{
		"DOMAIN":         "example.com",
		"MIHOMO_VERSION": "9.9.9",
		"MOSDNS_VERSION": "9.9.9",
		"MIHOMO_MTU":     "abc",
		"MIHOMO_STACK":   "system",
	})
	if err := env.Validate(); err != nil {
		t.Errorf("Validate() = %v", err)
	}
}
