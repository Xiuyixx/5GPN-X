package dns

import (
	"net"
	"testing"

	mdns "github.com/miekg/dns"
)

// TestPipelineOnRewrite verifies the OnRewrite record point: a
// synthesised A answer records (client IP, domain) for the ingress
// hint table, while rejects and upstream resolutions do not.
func TestPipelineOnRewrite(t *testing.T) {
	p := testPipeline(t, nil)
	var got []struct {
		client net.IP
		host   string
	}
	p.OnRewrite = func(clientIP net.IP, host string) {
		got = append(got, struct {
			client net.IP
			host   string
		}{clientIP, host})
	}

	// Private client, GFW domain, A query -> synthesised -> recorded.
	req := new(mdns.Msg)
	req.SetQuestion("Google.COM.", mdns.TypeA)
	w := &testResponseWriter{remote: &net.TCPAddr{IP: net.ParseIP("172.22.1.5")}}
	p.ServeDNS(w, req)
	if len(got) != 1 || got[0].host != "google.com" || !got[0].client.Equal(net.ParseIP("172.22.1.5")) {
		t.Fatalf("OnRewrite calls=%v, want [{172.22.1.5 google.com}]", got)
	}
	if len(w.msgs) != 1 || len(w.msgs[0].Answer) != 1 {
		t.Fatalf("ServeDNS wrote %d messages, want 1 synthesised answer", len(w.msgs))
	}

	// Same domain, AAAA query -> rejected, not recorded.
	req2 := new(mdns.Msg)
	req2.SetQuestion("google.com.", mdns.TypeAAAA)
	w2 := &testResponseWriter{remote: &net.TCPAddr{IP: net.ParseIP("172.22.1.5")}}
	p.ServeDNS(w2, req2)
	if len(got) != 1 {
		t.Fatalf("OnRewrite calls=%d after AAAA reject, want 1", len(got))
	}

	// China domain -> local resolution path, not synthesised, not
	// recorded.
	ex := &fakeExchanger{handle: func(req *mdns.Msg, _, _ string) (*mdns.Msg, error) {
		return fakeAResponse(req, "1.2.3.4", 60), nil
	}}
	p2 := testPipeline(t, ex)
	p2.OnRewrite = func(clientIP net.IP, host string) {
		t.Errorf("OnRewrite called for non-synthesised query: %s %s", clientIP, host)
	}
	req3 := new(mdns.Msg)
	req3.SetQuestion("baidu.com.", mdns.TypeA)
	w3 := &testResponseWriter{remote: &net.TCPAddr{IP: net.ParseIP("172.22.1.5")}}
	p2.ServeDNS(w3, req3)
}
