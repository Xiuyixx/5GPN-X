package monitor

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Xiuyixx/5GPN-X/internal/egress"
)

// dialProbe is the default probe implementation.
//
// Three semantics (see ProbeKind):
//
//   - Bare TCP connect: a non-SOCKS5 exit connects straight to the
//     node server, measuring gateway-to-node RTT.
//   - SOCKS5 version negotiation: only handshakes with the local
//     sing-box bridge, proving the proxy process is alive. The
//     latency is loopback-grade (tens of microseconds) and says
//     nothing about link delay.
//   - End-to-end: CONNECT through the bridge to the remote target
//     and complete an HTTP GET, timing only the request round
//     trip — the "how fast is this exit" users care about.
//
// Why end-to-end does HTTP instead of stopping at CONNECT: the
// bridge answers CONNECT optimistically and only then dials
// upstream, so a dead upstream still returns 0x00. Only a read
// HTTP response proves the whole chain works and yields a real
// round-trip time.
func dialProbe(ctx context.Context, t Target) (time.Duration, error) {
	if t.Socks5 && t.Remote != "" {
		return dialEndToEnd(ctx, t.Addr, t.Remote, t.Path)
	}

	d := net.Dialer{}
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", t.Addr)
	if err != nil {
		return time.Since(start), err
	}
	defer c.Close()
	if !t.Socks5 {
		return time.Since(start), nil
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return time.Since(start), fmt.Errorf("socks5 greeting: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return time.Since(start), fmt.Errorf("socks5 method reply: %w", err)
	}
	if resp[0] != 0x05 {
		return time.Since(start), fmt.Errorf("socks5 版本异常: %d", resp[0])
	}
	return time.Since(start), nil
}

// dialEndToEnd CONNECTs through the local SOCKS5 bridge to remote
// and completes one HTTP GET. The timing covers CONNECT + HTTP: the
// bridge handshake is tens of microseconds against a cross-border
// round trip, and the bridge dialer owns the whole handshake, so
// splitting the two apart buys nothing here.
func dialEndToEnd(ctx context.Context, bridge, remote, path string) (time.Duration, error) {
	host, portStr, err := net.SplitHostPort(remote)
	if err != nil {
		return 0, fmt.Errorf("探测目标 %q 格式错误: %w", remote, err)
	}
	if _, err := net.LookupPort("tcp", portStr); err != nil {
		return 0, fmt.Errorf("探测目标端口 %q 无效: %w", portStr, err)
	}
	if path == "" {
		path = DefaultProbePath
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	start := time.Now()
	dialer := egress.NewSOCKS5Dialer(bridge)
	conn, err := dialer.DialContext(ctx, remote)
	if err != nil {
		return time.Since(start), fmt.Errorf("经出口连接 %s 失败: %w", remote, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// HTTP round trip: only a readable response counts. CONNECT
	// success is not enough — the bridge answers optimistically.
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host)
	if _, err := io.WriteString(conn, req); err != nil {
		return time.Since(start), fmt.Errorf("HTTP 请求失败: %w", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return time.Since(start), fmt.Errorf("读取 HTTP 响应失败: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return time.Since(start), fmt.Errorf("HTTP 状态异常: %d", resp.StatusCode)
	}
	return time.Since(start), nil
}
