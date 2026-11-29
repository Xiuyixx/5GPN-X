package ruleset

import (
	"testing"
)

func TestDomainSetMatchesSubdomains(t *testing.T) {
	s := NewDomainSet([]string{"openai.com", "||claude.ai", "*.example.net"})
	for _, domain := range []string{"openai.com", "api.openai.com", "claude.ai", "x.claude.ai", "a.example.net"} {
		if !s.Match(domain) {
			t.Errorf("did not match %s", domain)
		}
	}
	if s.Match("notopenai.com") {
		t.Error("matched unrelated suffix")
	}
}
