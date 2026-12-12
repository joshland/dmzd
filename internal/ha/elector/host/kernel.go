// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// The real Kernel: the VIPs over rtnetlink in-process (Q-HA-43: no started tool on the critical path; a host that execs `ip` per action lost
// its VIPs under a CPU cap in the lab, R-ELECT-13), carrier from rtnetlink link events (not polled), gratuitous ARP from an AF_PACKET socket.

// NetKernel implements Kernel.
type NetKernel struct {
	mu    sync.Mutex // one netlink request at a time (the loop, and Close)
	fd    int
	seq   uint32
	links chan struct{}
	ann   *announcer
}

// OpenKernel opens the netlink sockets.
func OpenKernel(logf func(string, ...any)) (*NetKernel, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	k := &NetKernel{fd: fd, links: make(chan struct{}, 1), ann: newAnnouncer(logf)}
	lfd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if err := syscall.Bind(lfd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: syscall.RTNLGRP_LINK}); err != nil {
		syscall.Close(fd)
		syscall.Close(lfd)
		return nil, err
	}
	go func() {
		buf := make([]byte, 16384)
		for {
			_, _, err := syscall.Recvfrom(lfd, buf, 0)
			if err != nil && err != syscall.ENOBUFS && err != syscall.EINTR { // ENOBUFS: events lost, which is still a change
				return
			}
			select {
			case k.links <- struct{}{}:
			default:
			}
		}
	}()
	return k, nil
}

// Links implements Kernel.
func (k *NetKernel) Links() <-chan struct{} { return k.links }

// Carrier implements Kernel: the device is up and has carrier.
func (k *NetKernel) Carrier(dev string) bool {
	ifc, err := net.InterfaceByName(dev)
	return err == nil && ifc.Flags&net.FlagUp != 0 && ifc.Flags&net.FlagRunning != 0
}

// SetAddr implements Kernel.
func (k *NetKernel) SetAddr(v VIP, lifetime time.Duration) error {
	return k.addr(true, v, max(int(lifetime/time.Second), 1))
}

// DelAddr implements Kernel.
func (k *NetKernel) DelAddr(v VIP) error { return k.addr(false, v, 0) }

// Announce implements Kernel.
func (k *NetKernel) Announce(v VIP) { k.ann.start(v) }

// Cancel implements Kernel.
func (k *NetKernel) Cancel(v VIP) { k.ann.cancel(v) }

func nlattr(typ uint16, data []byte) []byte {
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

// addr adds or replaces (add) or deletes the VIP; lifetime in seconds for an add (valid and preferred alike: a held VIP is never deprecated).
func (k *NetKernel) addr(add bool, v VIP, lifetime int) error {
	ifc, err := net.InterfaceByName(v.Dev)
	if err != nil {
		return err
	}
	fam, raw := byte(syscall.AF_INET), v.Prefix.Addr().AsSlice()
	if v.Prefix.Addr().Is6() {
		fam = syscall.AF_INET6
	}
	body := make([]byte, 8)
	body[0], body[1] = fam, byte(v.Prefix.Bits())
	binary.LittleEndian.PutUint32(body[4:], uint32(ifc.Index))
	body = append(body, nlattr(syscall.IFA_LOCAL, raw)...)
	body = append(body, nlattr(syscall.IFA_ADDRESS, raw)...)
	if fam == syscall.AF_INET {
		bc := v.Prefix.Masked().Addr().As4()
		for i := v.Prefix.Bits(); i < 32; i++ {
			bc[i/8] |= 1 << (7 - uint(i%8))
		}
		if v.Prefix.Bits() < 31 {
			body = append(body, nlattr(syscall.IFA_BROADCAST, bc[:])...)
		}
	}
	typ, flags := uint16(syscall.RTM_DELADDR), uint16(syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	if add {
		typ, flags = syscall.RTM_NEWADDR, flags|syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE
		ci := make([]byte, 16)
		binary.LittleEndian.PutUint32(ci[0:], uint32(lifetime)) // preferred
		binary.LittleEndian.PutUint32(ci[4:], uint32(lifetime)) // valid
		body = append(body, nlattr(ifaCacheinfo, ci)...)
		if fam == syscall.AF_INET6 {
			f := make([]byte, 4)
			binary.LittleEndian.PutUint32(f, ifaFNodad)
			body = append(body, nlattr(ifaFlags, f)...)
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.seq++
	msg := make([]byte, 16, 16+len(body))
	binary.LittleEndian.PutUint32(msg[0:], uint32(16+len(body)))
	binary.LittleEndian.PutUint16(msg[4:], typ)
	binary.LittleEndian.PutUint16(msg[6:], flags)
	binary.LittleEndian.PutUint32(msg[8:], k.seq)
	msg = append(msg, body...)
	if err := syscall.Sendto(k.fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	for {
		n, _, err := syscall.Recvfrom(k.fd, buf, 0)
		if err != nil {
			return err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return err
		}
		for _, m := range msgs {
			if m.Header.Seq != k.seq || m.Header.Type != syscall.NLMSG_ERROR || len(m.Data) < 4 {
				continue
			}
			if e := int32(binary.LittleEndian.Uint32(m.Data)); e != 0 {
				op := "del"
				if add {
					op = "add"
				}
				return fmt.Errorf("%s %s dev %s: %v", op, v.Prefix, v.Dev, syscall.Errno(-e))
			}
			return nil
		}
	}
}

// Announcement schedule (R-ELECT-15): a request-form and a reply-form gratuitous ARP at once, then again every second, garpRepeat in all, and
// once more garpDelay after the takeover. IPv6 VIPs are not announced yet (no IPv6 VIP in split-ha's first round).
var (
	garpRepeat = 5
	garpEvery  = time.Second
	garpDelay  = 5 * time.Second
)

type announcer struct {
	mu   sync.Mutex
	gen  map[VIP]int
	logf func(string, ...any)
}

func newAnnouncer(logf func(string, ...any)) *announcer {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &announcer{gen: map[VIP]int{}, logf: logf}
}

func (a *announcer) cancel(v VIP) {
	a.mu.Lock()
	a.gen[v]++
	a.mu.Unlock()
}

func (a *announcer) live(v VIP, g int) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.gen[v] == g
}

func (a *announcer) start(v VIP) {
	if !v.Prefix.Addr().Is4() {
		return
	}
	a.mu.Lock()
	a.gen[v]++
	g := a.gen[v]
	a.mu.Unlock()
	go func() {
		start := time.Now()
		for i := 0; i < garpRepeat && a.live(v, g); i++ {
			if err := SendGARP(v); err != nil {
				a.logf("elector: gratuitous ARP for %s on %s: %v", v.Prefix.Addr(), v.Dev, err)
				return
			}
			time.Sleep(garpEvery)
		}
		if d := garpDelay - time.Since(start); d > 0 {
			time.Sleep(d)
		}
		if a.live(v, g) {
			SendGARP(v)
		}
	}()
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// ARPFrames builds the two gratuitous ARP frames for an IPv4 address from a MAC: the request form (target hardware address zero) and the reply
// form (target hardware address the sender's), both broadcast, sender and target protocol address the VIP.
func ARPFrames(mac net.HardwareAddr, ip [4]byte) [2][]byte {
	var out [2][]byte
	for i, op := range []uint16{1, 2} {
		b := make([]byte, 42)
		copy(b[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
		copy(b[6:12], mac)
		binary.BigEndian.PutUint16(b[12:], 0x0806)
		binary.BigEndian.PutUint16(b[14:], 1)      // Ethernet
		binary.BigEndian.PutUint16(b[16:], 0x0800) // IPv4
		b[18], b[19] = 6, 4
		binary.BigEndian.PutUint16(b[20:], op)
		copy(b[22:28], mac)
		copy(b[28:32], ip[:])
		if op == 2 {
			copy(b[32:38], mac)
		}
		copy(b[38:42], ip[:])
		out[i] = b
	}
	return out
}

// SendGARP sends both gratuitous ARP frames for the VIP from its device.
func SendGARP(v VIP) error {
	ifc, err := net.InterfaceByName(v.Dev)
	if err != nil {
		return err
	}
	if len(ifc.HardwareAddr) != 6 {
		return fmt.Errorf("%s has no Ethernet address", v.Dev)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(htons(0x0806)))
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	to := &syscall.SockaddrLinklayer{Protocol: htons(0x0806), Ifindex: ifc.Index, Halen: 6}
	copy(to.Addr[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	for _, fr := range ARPFrames(ifc.HardwareAddr, v.Prefix.Addr().As4()) {
		if err := syscall.Sendto(fd, fr, 0, to); err != nil {
			return err
		}
	}
	return nil
}

// ARPProbeFrame is an ARP probe (RFC 5227) for target from mac: a broadcast request whose sender protocol address is 0.0.0.0, so a node with no IPv4
// address on the device can ask who holds target.
func ARPProbeFrame(mac net.HardwareAddr, target [4]byte) []byte {
	b := ARPFrames(mac, target)[0]
	copy(b[28:32], []byte{0, 0, 0, 0})
	return b
}

// ARPProbe asks on dev who holds target and returns the MAC of the first reply, sending the probe once a second until timeout. It needs no IPv4
// address on dev: a split-ha node (R-SPLIT-12) checks its WAN gateway with it before it holds a slice's VIP.
func ARPProbe(dev string, target netip.Addr, timeout time.Duration) (net.HardwareAddr, error) {
	ifc, err := net.InterfaceByName(dev)
	if err != nil {
		return nil, err
	}
	if len(ifc.HardwareAddr) != 6 {
		return nil, fmt.Errorf("%s has no Ethernet address", dev)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(htons(0x0806)))
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(0x0806), Ifindex: ifc.Index}); err != nil {
		return nil, err
	}
	tv := syscall.NsecToTimeval((200 * time.Millisecond).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return nil, err
	}
	to := &syscall.SockaddrLinklayer{Protocol: htons(0x0806), Ifindex: ifc.Index, Halen: 6}
	copy(to.Addr[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	t4 := target.As4()
	frame := ARPProbeFrame(ifc.HardwareAddr, t4)
	buf := make([]byte, 1500)
	end := time.Now().Add(timeout)
	var sent time.Time
	for time.Now().Before(end) {
		if time.Since(sent) >= time.Second {
			if err := syscall.Sendto(fd, frame, 0, to); err != nil {
				return nil, err
			}
			sent = time.Now()
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			continue // the receive timeout: send again when a second is up
		}
		b := buf[:n]
		if n >= 42 && binary.BigEndian.Uint16(b[12:]) == 0x0806 && binary.BigEndian.Uint16(b[20:]) == 2 && bytes.Equal(b[28:32], t4[:]) {
			return net.HardwareAddr(append([]byte(nil), b[22:28]...)), nil
		}
	}
	return nil, fmt.Errorf("no ARP reply from %s on %s within %s", target, dev, timeout)
}
