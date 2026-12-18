// SPDX-License-Identifier: GPL-2.0-only

package ll

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Interface address flags of /proc/net/if_inet6.
const (
	ifaTentative = 0x40
	ifaDADFailed = 0x08
)

// linkLocalFrom returns the interface's first fe80::/10 address, or with want only that one, and whether it is usable (not tentative, DAD not failed), read from if_inet6 content.
func linkLocalFrom(procIfInet6, ifname, want string) (addr string, usable bool, found bool) {
	sc := bufio.NewScanner(strings.NewReader(procIfInet6))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 || f[5] != ifname || !strings.HasPrefix(strings.ToLower(f[0]), "fe80") {
			continue
		}
		flags, err := strconv.ParseUint(f[4], 16, 32)
		if err != nil {
			continue
		}
		var b [16]byte
		for i := range b {
			v, err := strconv.ParseUint(f[0][2*i:2*i+2], 16, 8)
			if err != nil {
				return "", false, false
			}
			b[i] = byte(v)
		}
		if want != "" && net.IP(b[:]).String() != want {
			continue
		}
		return net.IP(b[:]).String(), flags&(ifaTentative|ifaDADFailed) == 0, true
	}
	return "", false, false
}

// WaitLinkLocal polls until the interface has a non-tentative link-local address, or fails after the bound.
func WaitLinkLocal(ifname string, bound time.Duration) (string, error) {
	return waitLinkLocal(ifname, "", bound)
}

// WaitFixedLinkLocal is WaitLinkLocal for one address: an interface may hold others, and the kernel lists them in hash order (report-147).
func WaitFixedLinkLocal(ifname, addr string, bound time.Duration) error {
	_, err := waitLinkLocal(ifname, addr, bound)
	return err
}

func waitLinkLocal(ifname, want string, bound time.Duration) (string, error) {
	deadline := time.Now().Add(bound)
	last := strings.TrimSpace("no link-local address " + want)
	for {
		b, err := os.ReadFile("/proc/net/if_inet6")
		if err != nil {
			return "", err
		}
		a, ok, found := linkLocalFrom(string(b), ifname, want)
		switch {
		case ok:
			return a, nil
		case found:
			last = "link-local address " + a + " still tentative"
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("ll: %s: %s after %s (DAD)", ifname, last, bound)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

type datagram struct {
	b    []byte
	from string
}

// SockTransport is the real Transport: a unicast socket on [fe80::x%if]:port (sends, and receives heartbeats) and a socket bound to
// [ff02::1%if]:port (receives hellos; a socket bound to a unicast address does not see multicast).
type SockTransport struct {
	Iface string
	Local string
	port  int
	uni   net.PacketConn
	grp   net.PacketConn
	in    chan datagram
}

// OpenSock waits (bounded) for DAD, then binds both sockets.
func OpenSock(ifname string, port int, dadWait time.Duration) (*SockTransport, error) {
	if port == 0 {
		port = DefaultPort
	}
	local, err := WaitLinkLocal(ifname, dadWait)
	if err != nil {
		return nil, err
	}
	// SO_REUSEADDR on both sockets: the group and the unicast address share the port, and another path (another interface) may bind the same group.
	lc := net.ListenConfig{Control: reuse}
	uni, err := lc.ListenPacket(context.Background(), "udp6", net.JoinHostPort(local+"%"+ifname, strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("ll: bind %s: %w", local, err)
	}
	grp, err := lc.ListenPacket(context.Background(), "udp6", net.JoinHostPort(GroupAllNodes+"%"+ifname, strconv.Itoa(port)))
	if err != nil {
		uni.Close()
		return nil, fmt.Errorf("ll: bind %s: %w", GroupAllNodes, err)
	}
	t := &SockTransport{Iface: ifname, Local: local, port: port, uni: uni, grp: grp, in: make(chan datagram, 32)}
	for _, c := range []net.PacketConn{uni, grp} {
		go func(c net.PacketConn) {
			buf := make([]byte, 2048)
			for {
				n, a, err := c.ReadFrom(buf)
				if err != nil {
					return
				}
				ua, ok := a.(*net.UDPAddr)
				if !ok {
					continue
				}
				select {
				case t.in <- datagram{append([]byte(nil), buf[:n]...), ua.IP.String()}:
				default: // a flood is dropped, not queued without bound
				}
			}
		}(c)
	}
	return t, nil
}

// Send implements Transport.
func (t *SockTransport) Send(to string, b []byte) error {
	if to == "" {
		to = GroupAllNodes
	}
	_, err := t.uni.WriteTo(b, &net.UDPAddr{IP: net.ParseIP(to), Port: t.port, Zone: t.Iface})
	return err
}

// Recv implements Transport.
func (t *SockTransport) Recv(d time.Duration) ([]byte, string, error) {
	select {
	case m := <-t.in:
		return m.b, m.from, nil
	case <-time.After(d):
		return nil, "", ErrTimeout
	}
}

// Close implements Transport.
func (t *SockTransport) Close() error {
	t.grp.Close()
	return t.uni.Close()
}

func reuse(_, _ string, rc syscall.RawConn) error {
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1) }); err != nil {
		return err
	}
	return serr
}
