//go:build linux

package quic

import (
	"fmt"
	"net"
	"syscall"
	"time"
	"unsafe"
)

// pktinfoConn is a *net.UDPConn that records the destination address
// of every received datagram (IP_PKTINFO / IPV6_PKTINFO) and can send
// a reply with an explicit source address.
//
// Background (N1, acceptance 2026-11-28 §9): the takeover listener
// binds the wildcard address, so a plain WriteToUDP lets the kernel
// pick the reply source from the route to the client — 172.22.0.1 for
// clients on the tunnel network — even when the client dialled a
// different synthetic gateway IP (historically the server's public
// IP, 203.0.113.27 in TEST-NET-3 documentation form). RFC 9000 §9 requires a QUIC client to drop
// packets from an unknown server address, so every compliant client
// (aioquic, Chrome, quic-go) drops the handshake. Replying from
// the recorded destination address — the address the client
// originally targeted — fixes this.
//
// Since P3 the default synthetic gateway IP is 172.22.0.1 itself,
// so reply source and dial target agree without this mechanism;
// the pktinfo path is kept as defence in depth for deployed
// configs that still carry the public IP (P7 migrates them).
//
// Only the source address is pinned (ipi_spec_dst / ipi6_addr). The
// receiving interface is deliberately NOT pinned: the gateway
// topology is asymmetric (clients live on the lo tunnel network,
// the gateway IP on the public interface), so forcing replies out
// of the receiving interface could make the route lookup for the
// client fail. With ifindex 0 the kernel routes to the client
// exactly as a plain send would — only the source address differs,
// which is precisely what RFC 9000 checks.
//
// The socket family follows the listen address: an IPv4 wildcard
// ("0.0.0.0:443", the production listen) uses IP_PKTINFO; an IPv6
// wildcard (":443", the standalone binary's default, dual-stack on
// Linux) uses IPV6_PKTINFO, which also covers IPv4-mapped packets.
// Enabling the option is fail-hard at construction: a listener that
// cannot report destinations would silently serve broken QUIC again.
type pktinfoConn struct {
	conn *net.UDPConn
	ipv6 bool
}

func newPktinfoConn(c *net.UDPConn) (*pktinfoConn, error) {
	p := &pktinfoConn{conn: c}
	if ip := c.LocalAddr().(*net.UDPAddr).IP; ip != nil && ip.To4() == nil {
		p.ipv6 = true
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("quic pktinfo: SyscallConn: %w", err)
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		if p.ipv6 {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_RECVPKTINFO, 1)
		} else {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1)
		}
	}); err != nil {
		return nil, fmt.Errorf("quic pktinfo: SyscallConn.Control: %w", err)
	}
	if sockErr != nil {
		return nil, fmt.Errorf("quic pktinfo: enable recv pktinfo: %w", sockErr)
	}
	return p, nil
}

// ReadFromUDPWithDst reads one datagram and returns the source
// address plus the destination address it was sent to (nil when the
// kernel reported none).
func (p *pktinfoConn) ReadFromUDPWithDst(buf []byte) (int, *net.UDPAddr, net.IP, error) {
	// One buffer sized for the larger (IPv6) control message covers
	// both families.
	oob := make([]byte, syscall.CmsgSpace(20))
	n, oobn, _, addr, err := p.conn.ReadMsgUDP(buf, oob)
	if err != nil {
		return 0, nil, nil, err
	}
	return n, addr, parsePktinfo(oob[:oobn]), nil
}

// WriteToUDPFrom sends b to addr using src as the source address. A
// nil src falls back to a plain WriteToUDP with a kernel-chosen
// source.
func (p *pktinfoConn) WriteToUDPFrom(b []byte, addr *net.UDPAddr, src net.IP) (int, error) {
	if src == nil {
		return p.conn.WriteToUDP(b, addr)
	}
	oob := buildPktinfoOOB(p.ipv6, src)
	if oob == nil {
		return p.conn.WriteToUDP(b, addr)
	}
	n, _, err := p.conn.WriteMsgUDP(b, oob, addr)
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (p *pktinfoConn) SetReadDeadline(t time.Time) error { return p.conn.SetReadDeadline(t) }
func (p *pktinfoConn) Close() error                      { return p.conn.Close() }

// parsePktinfo extracts the destination address from ancillary data.
// IPv4 layout (struct in_pktinfo): ifindex (4), spec_dst (4), addr
// (4) — addr is the destination. IPv6 layout (struct in6_pktinfo):
// addr (16), ifindex (4). The interface index is not needed (see
// the note on WriteToUDPFrom) and is ignored.
func parsePktinfo(oob []byte) net.IP {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil
	}
	for _, m := range msgs {
		switch {
		case m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == syscall.IP_PKTINFO && len(m.Data) >= 12:
			return net.IPv4(m.Data[8], m.Data[9], m.Data[10], m.Data[11])
		case m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == syscall.IPV6_PKTINFO && len(m.Data) >= 20:
			dst := make(net.IP, 16)
			copy(dst, m.Data[:16])
			return dst
		}
	}
	return nil
}

// buildPktinfoOOB builds the ancillary data that pins the source
// address of one outgoing datagram: ipi_spec_dst (IPv4) / ipi6_addr
// (IPv6). The interface index is left 0 so the kernel routes to the
// destination normally (see the note on pktinfoConn). A nil result
// means the address does not fit the socket family.
func buildPktinfoOOB(ipv6 bool, src net.IP) []byte {
	if ipv6 {
		ip := src.To16()
		if ip == nil {
			return nil
		}
		const pktinfoLen = 20 // sizeof(struct in6_pktinfo)
		oob := make([]byte, syscall.CmsgSpace(pktinfoLen))
		hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
		hdr.Level = syscall.IPPROTO_IPV6
		hdr.Type = syscall.IPV6_PKTINFO
		hdr.Len = uint64(syscall.CmsgLen(pktinfoLen))
		off := syscall.CmsgLen(0)
		copy(oob[off:off+16], ip)
		// ifindex at off+16 stays 0: route-chosen interface.
		return oob
	}
	ip := src.To4()
	if ip == nil {
		return nil
	}
	const pktinfoLen = 12 // sizeof(struct in_pktinfo)
	oob := make([]byte, syscall.CmsgSpace(pktinfoLen))
	hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
	hdr.Level = syscall.IPPROTO_IP
	hdr.Type = syscall.IP_PKTINFO
	hdr.Len = uint64(syscall.CmsgLen(pktinfoLen))
	off := syscall.CmsgLen(0)
	// ifindex at off stays 0: route-chosen interface.
	copy(oob[off+4:off+8], ip) // ipi_spec_dst: the source to send from
	copy(oob[off+8:off+12], ip)
	return oob
}
