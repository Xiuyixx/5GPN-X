package ingress

import "net"

// closeWrite half-closes a connection after the copy in one
// direction finishes, so the peer sees FIN and the other direction
// can drain (extracted from the retired tcp_proxy.go: the gateway's
// relay loop is the only remaining caller).
//
// The interface assertion (not *net.TCPConn) is load-bearing: the
// relay's upstream is usually a *FirstByteGuard, which only embeds
// net.Conn and implements CloseWrite itself (egress/firstbyte.go).
// A *net.TCPConn assertion would silently no-op on the guard, the
// upstream would never see FIN, and a ReadAll-style client would
// wait forever for EOF.
func closeWrite(c net.Conn) error {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
