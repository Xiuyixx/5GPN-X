//go:build !linux

package quic

import (
	"net"
	"time"
)

// pktinfoConn is the non-Linux fallback for the Linux-only
// IP_PKTINFO/IPV6_PKTINFO implementation (see pktinfo_linux.go): the
// destination address is never reported, so replies fall back to a
// plain WriteToUDP with a kernel-chosen source. The production
// gateway is Linux, so this path is only for portability of the
// build, not for serving.
type pktinfoConn struct {
	conn *net.UDPConn
}

func newPktinfoConn(c *net.UDPConn) (*pktinfoConn, error) {
	return &pktinfoConn{conn: c}, nil
}

func (p *pktinfoConn) ReadFromUDPWithDst(buf []byte) (int, *net.UDPAddr, net.IP, error) {
	n, addr, err := p.conn.ReadFromUDP(buf)
	return n, addr, nil, err
}

func (p *pktinfoConn) WriteToUDPFrom(b []byte, addr *net.UDPAddr, src net.IP) (int, error) {
	return p.conn.WriteToUDP(b, addr)
}

func (p *pktinfoConn) SetReadDeadline(t time.Time) error { return p.conn.SetReadDeadline(t) }
func (p *pktinfoConn) Close() error                      { return p.conn.Close() }
