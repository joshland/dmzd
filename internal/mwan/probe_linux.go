// SPDX-License-Identifier: GPL-2.0-only

package mwan

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"syscall"
	"time"
)

// Probe sends one ICMP echo to dst from a raw socket bound to dev with SO_MARK set to mark, so the member's policy rule takes it through the member's
// own table (R-MWAN-6: in-process, no started tool). It returns whether an echo reply from dst came back within timeout, and the round trip.
func Probe(dev string, mark uint32, dst netip.Addr, seq uint16, timeout time.Duration) (bool, time.Duration, error) {
	if !dst.Is4() {
		return false, 0, errors.New("mwan: an IPv4 target only")
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMP)
	if err != nil {
		return false, 0, os.NewSyscallError("socket", err)
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, int(mark)); err != nil {
		return false, 0, os.NewSyscallError("SO_MARK", err)
	}
	if err := syscall.SetsockoptString(fd, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev); err != nil {
		return false, 0, os.NewSyscallError("SO_BINDTODEVICE", err)
	}
	id := uint16(os.Getpid())
	pkt := echo(id, seq)
	sent := time.Now()
	if err := syscall.Sendto(fd, pkt, 0, &syscall.SockaddrInet4{Addr: dst.As4()}); err != nil {
		return false, 0, nil // no route, no carrier: no answer
	}
	deadline := sent.Add(timeout)
	buf := make([]byte, 1500)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return false, 0, nil
		}
		tv := syscall.NsecToTimeval(left.Nanoseconds())
		if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
			return false, 0, os.NewSyscallError("SO_RCVTIMEO", err)
		}
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
				continue
			}
			return false, 0, nil
		}
		src, ok := from.(*syscall.SockaddrInet4)
		if ok && netip.AddrFrom4(src.Addr) == dst && isReply(buf[:n], id, seq) {
			return true, time.Since(sent), nil
		}
	}
}

// echo is an ICMP echo request with id and seq and an 8-byte payload.
func echo(id, seq uint16) []byte {
	b := make([]byte, 16)
	b[0] = 8 // echo request
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	copy(b[8:], "dmz-mwan")
	binary.BigEndian.PutUint16(b[2:], checksum(b))
	return b
}

// isReply says whether a raw IPv4 packet is the echo reply to id and seq.
func isReply(p []byte, id, seq uint16) bool {
	if len(p) < 20 {
		return false
	}
	ihl := int(p[0]&0x0f) * 4
	if len(p) < ihl+8 {
		return false
	}
	icmp := p[ihl:]
	return icmp[0] == 0 && binary.BigEndian.Uint16(icmp[4:]) == id && binary.BigEndian.Uint16(icmp[6:]) == seq
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// TableGateway reads the gateway of the default route in a routing table over netlink (R-MWAN-6: a DHCP member's gateway is in its own table).
func TableGateway(table int) (netip.Addr, bool) {
	b, err := syscall.NetlinkRIB(syscall.RTM_GETROUTE, syscall.AF_INET)
	if err != nil {
		return netip.Addr{}, false
	}
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return netip.Addr{}, false
	}
	return defaultGateway(msgs, table)
}

// defaultGateway finds the default route's gateway of table among route messages.
func defaultGateway(msgs []syscall.NetlinkMessage, table int) (netip.Addr, bool) {
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWROUTE || len(m.Data) < syscall.SizeofRtMsg {
			continue
		}
		dstLen, tbl := m.Data[1], uint32(m.Data[4])
		if dstLen != 0 {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			continue
		}
		var gw netip.Addr
		for _, a := range attrs {
			switch a.Attr.Type {
			case syscall.RTA_TABLE:
				if len(a.Value) == 4 {
					tbl = binary.NativeEndian.Uint32(a.Value) // netlink attributes are in host order
				}
			case syscall.RTA_GATEWAY:
				if len(a.Value) == 4 {
					gw = netip.AddrFrom4([4]byte(a.Value))
				}
			}
		}
		if tbl == uint32(table) && gw.IsValid() {
			return gw, true
		}
	}
	return netip.Addr{}, false
}
