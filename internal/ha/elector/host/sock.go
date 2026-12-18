// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll"
)

// SockTransport is the real Transport: per path one UDP socket on the device's link-local address, bound to the device (SO_BINDTODEVICE), so a
// frame is attributed to the path whose socket read it and a flood on one device never fills another's queue (lab flood-hard, R-ELECT-21).
type SockTransport struct {
	conns map[string]*net.UDPConn
	queue map[string]chan Datagram
	wake  chan struct{}
	port  int
}

const queueLen = 512

// OpenTransport binds one socket per device on self, the node's fixed link-local address there (waiting, bounded, for DAD), and the port. Never on another one the
// device may hold: the peer sends to the fixed address and takes frames from it only (R-ELECT-21, report-147).
func OpenTransport(devs []string, self netip.Addr, port int, dadWait time.Duration) (*SockTransport, error) {
	t := &SockTransport{conns: map[string]*net.UDPConn{}, queue: map[string]chan Datagram{}, wake: make(chan struct{}, 1), port: port}
	for _, dev := range devs {
		local := self.String()
		if err := ll.WaitFixedLinkLocal(dev, local, dadWait); err != nil {
			t.Close()
			return nil, err
		}
		dev := dev
		lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
			var serr error
			if err := rc.Control(func(fd uintptr) {
				serr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev)
			}); err != nil {
				return err
			}
			return serr
		}}
		pc, err := lc.ListenPacket(context.Background(), "udp6", net.JoinHostPort(local+"%"+dev, strconv.Itoa(port)))
		if err != nil {
			t.Close()
			return nil, fmt.Errorf("elector: bind %s on %s: %w", local, dev, err)
		}
		c := pc.(*net.UDPConn)
		q := make(chan Datagram, queueLen)
		t.conns[dev], t.queue[dev] = c, q
		go func() {
			buf := make([]byte, 2048)
			for {
				n, a, err := c.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				select {
				case q <- Datagram{From: a.Addr(), B: append([]byte(nil), buf[:n]...)}:
				default: // full: this path's flood is dropped here, the other paths are untouched
				}
				select {
				case t.wake <- struct{}{}:
				default:
				}
			}
		}()
	}
	return t, nil
}

// Send implements Transport: to the peer's link-local address on the device.
func (t *SockTransport) Send(dev string, to netip.Addr, b []byte) error {
	c := t.conns[dev]
	if c == nil {
		return fmt.Errorf("no socket on %s", dev)
	}
	_, err := c.WriteToUDPAddrPort(b, netip.AddrPortFrom(to.WithZone(dev), uint16(t.port)))
	return err
}

// Recv implements Transport.
func (t *SockTransport) Recv(dev string) <-chan Datagram { return t.queue[dev] }

// Wake implements Transport.
func (t *SockTransport) Wake() <-chan struct{} { return t.wake }

// Close closes every socket.
func (t *SockTransport) Close() {
	for _, c := range t.conns {
		c.Close()
	}
}
