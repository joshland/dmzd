// SPDX-License-Identifier: GPL-2.0-only

// Package garp sends gratuitous ARP: the HA VIPs (internal/ha/elector/host) and the static WAN addresses of R-NET-15 (Q-NET-10), so that the ISP's router and every
// neighbour on the segment forget a MAC they cached for the address before.
package garp

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// Frames are the two gratuitous ARP frames for ip from mac: the request form (target hardware address zero) and the reply form (target hardware address the
// sender's), both broadcast, sender and target protocol address ip.
func Frames(mac net.HardwareAddr, ip [4]byte) [2][]byte {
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

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Send sends both frames for addr from dev once.
func Send(dev string, addr netip.Addr) error {
	if !addr.Is4() {
		return fmt.Errorf("%s is not an IPv4 address", addr)
	}
	ifc, err := net.InterfaceByName(dev)
	if err != nil {
		return err
	}
	if len(ifc.HardwareAddr) != 6 {
		return fmt.Errorf("%s has no Ethernet address", dev)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(htons(0x0806)))
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	to := &syscall.SockaddrLinklayer{Protocol: htons(0x0806), Ifindex: ifc.Index, Halen: 6}
	copy(to.Addr[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	for _, fr := range Frames(ifc.HardwareAddr, addr.As4()) {
		if err := syscall.Sendto(fd, fr, 0, to); err != nil {
			return err
		}
	}
	return nil
}

// Rounds and Gap are R-NET-15: three rounds a second apart.
const (
	Rounds = 3
	Gap    = time.Second
)

// Announce sends every address Rounds times, Gap apart, through send (Send in production). It returns the first error per address, and stops early when ctx
// ends; a failed round does not stop the next.
func Announce(ctx context.Context, dev string, addrs []netip.Addr, send func(string, netip.Addr) error, sleep func(context.Context, time.Duration) bool) []error {
	var errs []error
	failed := map[netip.Addr]bool{}
	for r := 0; r < Rounds; r++ {
		if r > 0 && !sleep(ctx, Gap) {
			break
		}
		for _, a := range addrs {
			if err := send(dev, a); err != nil && !failed[a] {
				failed[a] = true
				errs = append(errs, fmt.Errorf("gratuitous ARP for %s on %s: %w", a, dev, err))
			}
		}
	}
	return errs
}

// Sleep waits d, false when ctx ends first.
func Sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
