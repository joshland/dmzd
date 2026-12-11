// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// The VIPs set in-process over rtnetlink (Q-HA-43: no started tool on the critical path). A host that execs `ip` per action applies a lifetime
// computed before the exec; on a starved host the exec takes seconds of wall time and the address outlives the peer's takeover (lab cpu-cap,
// 2026-12-10). labd -addr=ip keeps the exec path for the comparison.

type nl struct {
	fd  int
	seq uint32
}

func openNL() (*nl, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return &nl{fd: fd}, nil
}

func attr(typ uint16, data []byte) []byte {
	l := 4 + len(data)
	b := make([]byte, (l+3)&^3)
	binary.LittleEndian.PutUint16(b[0:], uint16(l))
	binary.LittleEndian.PutUint16(b[2:], typ)
	copy(b[4:], data)
	return b
}

const (
	ifaCacheinfo = 6
	ifaFlags     = 8
	ifaFNodad    = 0x02
)

// addr adds or replaces (add true) or deletes cidr on dev; lifetime in seconds (0: forever) for an add.
func (n *nl) addr(add bool, cidr, dev string, lifetime int) error {
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		return err
	}
	ifc, err := net.InterfaceByName(dev)
	if err != nil {
		return err
	}
	fam, raw := byte(syscall.AF_INET), pfx.Addr().AsSlice()
	if pfx.Addr().Is6() {
		fam = syscall.AF_INET6
	}
	body := make([]byte, 8)
	body[0], body[1] = fam, byte(pfx.Bits())
	binary.LittleEndian.PutUint32(body[4:], uint32(ifc.Index))
	body = append(body, attr(syscall.IFA_LOCAL, raw)...)
	body = append(body, attr(syscall.IFA_ADDRESS, raw)...)
	typ, flags := uint16(syscall.RTM_DELADDR), uint16(syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	if add {
		typ, flags = syscall.RTM_NEWADDR, flags|syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE
		if lifetime > 0 {
			ci := make([]byte, 16)
			binary.LittleEndian.PutUint32(ci[0:], uint32(lifetime))
			binary.LittleEndian.PutUint32(ci[4:], uint32(lifetime))
			body = append(body, attr(ifaCacheinfo, ci)...)
		}
		if fam == syscall.AF_INET6 {
			f := make([]byte, 4)
			binary.LittleEndian.PutUint32(f, ifaFNodad)
			body = append(body, attr(ifaFlags, f)...)
		}
	}
	n.seq++
	msg := make([]byte, 16, 16+len(body))
	binary.LittleEndian.PutUint32(msg[0:], uint32(16+len(body)))
	binary.LittleEndian.PutUint16(msg[4:], typ)
	binary.LittleEndian.PutUint16(msg[6:], flags)
	binary.LittleEndian.PutUint32(msg[8:], n.seq)
	msg = append(msg, body...)
	if err := syscall.Sendto(n.fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	for {
		k, _, err := syscall.Recvfrom(n.fd, buf, 0)
		if err != nil {
			return err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:k])
		if err != nil {
			return err
		}
		for _, m := range msgs {
			if m.Header.Seq != n.seq || m.Header.Type != syscall.NLMSG_ERROR || len(m.Data) < 4 {
				continue
			}
			if e := int32(binary.LittleEndian.Uint32(m.Data)); e != 0 {
				return fmt.Errorf("%s %s dev %s: %v", map[bool]string{true: "add", false: "del"}[add], cidr, dev, syscall.Errno(-e))
			}
			return nil
		}
	}
}
