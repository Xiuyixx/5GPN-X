// Package probe provides end-to-end diagnosis: layer-by-layer
// verdicts with a readable conclusion (5gpn-next internal/probe).
//
// The point (learned from a WhatsApp registration failure that only
// showed "no internet"): without layered diagnosis, "the出口 has no
// IPv6 + dial timeout too long" is indistinguishable from "no
// network" to the user. Each layer reports its own verdict, and a
// missing exit is an explicit error — never a silent fallback.
package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/policy"
	"github.com/Xiuyixx/5GPN-X/internal/trace"
)

// nonTLSSuffixes lists services known not to speak standard TLS.
// WhatsApp chat servers run a proprietary Noise handshake on 443:
// sending a ClientHello gets an RST. Reporting that as failure
// would raise a false "WhatsApp is broken" alarm.
var nonTLSSuffixes = []string{
	"g.whatsapp.net",
	"e1.whatsapp.net", "e2.whatsapp.net", "e3.whatsapp.net",
	"e4.whatsapp.net", "e5.whatsapp.net", "e6.whatsapp.net",
	"e7.whatsapp.net", "e8.whatsapp.net", "e9.whatsapp.net",
	"e10.whatsapp.net", "e11.whatsapp.net", "e12.whatsapp.net",
	"e13.whatsapp.net", "e14.whatsapp.net", "e15.whatsapp.net",
	"e16.whatsapp.net",
}

// nonTLSPorts lists ports that normally do not run standard TLS.
var nonTLSPorts = map[int]string{
	5222: "XMPP（推送通道）",
	5223: "XMPP over 私有 TLS",
	5228: "GMS/FCM 推送",
	5229: "GMS/FCM 推送",
	5230: "GMS/FCM 推送",
	80:   "明文 HTTP",
}

// Policy is the decision source a Prober asks. policy.Engine
// satisfies it (MatchContext has a pointer receiver).
type Policy interface {
	MatchContext(ctx context.Context, t policy.Target) policy.Decision
}

// Egress resolves exit names to dialers. egress.Registry satisfies
// it (Get / Direct / HasProxy).
type Egress interface {
	Get(name string) (egress.Dialer, bool)
	Direct() egress.Dialer
	HasProxy() bool
}

// Prober runs the diagnosis.
type Prober struct {
	Policy Policy
	Egress Egress
}

// Run diagnoses target ("chatgpt.com" or "chatgpt.com:443") through
// the five layers: ingress → policy → egress → connect → app.
func (p *Prober) Run(ctx context.Context, target string) *trace.Trace {
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(strings.Trim(target, "[]"), "443")
	}

	tr := trace.New("probe", target, "local")

	// [1] 入口
	tr.Step(trace.StageIngress, trace.StatusOK, "probe 本地发起（跳过客户端接入）")

	// [2] 策略
	t, _ := policy.ParseTarget(target)
	dec := p.Policy.MatchContext(ctx, t)
	if dec.Err != nil {
		// Unresolvable category: fail-closed, as the gateway does.
		tr.Fail(trace.StagePolicy, dec.Err, "策略无法判定 %q", target)
		return tr
	}
	kind := "域名"
	if t.IsIP() {
		kind = "裸 IP，按 IP/GEOIP 判定"
	} else if strings.HasPrefix(dec.Rule, "GEOIP,") || strings.HasPrefix(dec.Rule, "IP-CIDR,") {
		kind = "域名已解析为目标 IP，再按 IP/GEOIP 判定"
	}
	switch {
	case dec.IsBlock():
		tr.Step(trace.StagePolicy, trace.StatusOK, "%s [%s] → 拦截", dec.Rule, kind)
		tr.Step(trace.StageEgress, trace.StatusSkipped, "策略为拦截，不建立连接")
		return tr
	case dec.IsDirect():
		tr.Step(trace.StagePolicy, trace.StatusOK, "%s [%s] → 直连", dec.Rule, kind)
	default:
		tr.Step(trace.StagePolicy, trace.StatusOK, "%s [%s] → 代理:%s",
			dec.Rule, kind, orDefault(dec.EgressName(), "默认"))
	}

	// [3] 出口
	var d egress.Dialer
	switch {
	case dec.IsDirect():
		d = p.Egress.Direct()
		tr.Step(trace.StageEgress, trace.StatusOK, "DIRECT（本机直出）")

	default:
		got, ok := p.Egress.Get(dec.EgressName())
		d = got
		switch {
		case !ok:
			// The rule names an exit that does not exist: a
			// configuration error that must be reported
			// explicitly, never silently fallen back to direct.
			// The dial below still runs, through DIRECT, so
			// the trace also shows what the fallback achieves.
			d = p.Egress.Direct()
			tr.Fail(trace.StageEgress,
				fmt.Errorf("出口 %q 未在配置中定义", dec.EgressName()),
				"出口缺失，已回退 DIRECT（请检查出口配置）")
		case !p.Egress.HasProxy():
			// Policy wants a proxy but no non-direct exit is
			// configured at all: traffic really leaves from the
			// gateway host, and walled targets will fail there.
			tr.Step(trace.StageEgress, trace.StatusWarn,
				"未配置任何代理出口，实际由 DIRECT 本机直出")
		default:
			tr.Step(trace.StageEgress, trace.StatusOK, "出口 %s", dec.EgressName())
		}
	}

	// [4] 连接
	dctx, cancel := context.WithTimeout(ctx, egress.DialTimeout)
	defer cancel()
	conn, err := d.DialContext(dctx, target)
	if err != nil {
		hint := "目标不可达"
		if errors.Is(err, policy.ErrNoIPv6) {
			hint = "出口无 IPv6，已快速失败以促使客户端回落 IPv4"
		} else if !p.Egress.HasProxy() && dec.IsProxy() {
			hint = "本机直出无法到达该目标；配置代理出口后应可恢复"
		}
		tr.Fail(trace.StageConnect, err, "TCP 拨号失败 —— %s", hint)
		return tr
	}
	defer conn.Close()
	tr.Step(trace.StageConnect, trace.StatusOK, "TCP %s 已建立", conn.RemoteAddr())

	// [5] 应用层
	p.checkAppLayer(ctx, tr, conn, t)
	return tr
}

// checkAppLayer verifies the application layer, distinguishing a
// real failure from "the peer does not speak TLS".
func (p *Prober) checkAppLayer(ctx context.Context, tr *trace.Trace, conn net.Conn, t policy.Target) {
	if t.IsIP() {
		tr.Step(trace.StageApp, trace.StatusSkipped, "目标为裸 IP，无 SNI 可校验")
		return
	}
	if why, ok := nonTLSPorts[t.Port]; ok {
		tr.Step(trace.StageApp, trace.StatusSkipped, "端口 %d 通常为 %s，跳过 TLS 校验", t.Port, why)
		return
	}
	if isKnownNonTLS(t.Host) {
		tr.Step(trace.StageApp, trace.StatusSkipped,
			"%s 使用私有握手（非标准 TLS），TCP 可达即视为正常", t.Host)
		return
	}

	tc := tls.Client(conn, &tls.Config{ServerName: t.Host, MinVersion: tls.VersionTLS12})
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.HandshakeContext(ctx); err != nil {
		// TCP is up; only the TLS handshake failed. Usually a
		// private protocol or a port used for something else —
		// not "network unavailable".
		if isBenignTLSError(err) {
			tr.Step(trace.StageApp, trace.StatusWarn,
				"TCP 可达但非标准 TLS（私有协议或非 HTTPS 端口，通常正常）")
			return
		}
		tr.Fail(trace.StageApp, err, "TLS 握手失败 SNI=%s", t.Host)
		return
	}
	st := tc.ConnectionState()
	tr.Step(trace.StageApp, trace.StatusOK, "TLS %s ALPN=%s 证书校验通过",
		tlsVersionName(st.Version), orDefault(st.NegotiatedProtocol, "-"))
}

func isKnownNonTLS(host string) bool {
	h := strings.ToLower(host)
	for _, s := range nonTLSSuffixes {
		if h == s {
			return true
		}
	}
	return false
}

// isBenignTLSError reports whether a TLS failure means "the peer
// does not speak TLS" rather than a real fault.
func isBenignTLSError(err error) bool {
	if errors.Is(err, io.EOF) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false // a timeout looks like a real outage
	}
	msg := err.Error()
	for _, s := range []string{
		"connection reset by peer",
		"unexpected EOF",
		"EOF",
		"first record does not look like a TLS handshake",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "1.3"
	case tls.VersionTLS12:
		return "1.2"
	}
	return fmt.Sprintf("0x%04x", v)
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// NormalizeTarget cleans user input into "host[:port]".
//
// Users often paste a full URL (https://ipinfo.io/ip); strip the
// scheme, userinfo, path, query and fragment, keeping only host
// and port.
func NormalizeTarget(s string) string {
	s = strings.TrimSpace(s)
	// scheme://
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	// path / query / fragment (an IPv6 literal contains ']', so
	// cut only after its closing bracket)
	cutFrom := 0
	if strings.HasPrefix(s, "[") {
		if j := strings.Index(s, "]"); j >= 0 {
			cutFrom = j
		}
	}
	if i := strings.IndexAny(s[cutFrom:], "/?#"); i >= 0 {
		s = s[:cutFrom+i]
	}
	// user:pass@host
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	return s
}
