// SPDX-License-Identifier: GPL-2.0-only

package capture

import (
	"bufio"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// Packet is one captured header line. No payload is ever held.
type Packet struct {
	Time    float64 // seconds since the epoch
	Iface   string
	Dir     string // "in", "out" or "" when the capture was both ways
	Proto   string // tcp, udp, icmp, icmp6, other
	Src     netip.Addr
	Dst     netip.Addr
	SrcPort int
	DstPort int
	Flags   string // TCP flags as tcpdump prints them ("S", "R.", ...)
	Length  int
	ICMP    string // the ICMP text, e.g. "host 1.1.1.1 unreachable"
}

// ParseLine parses one line of `tcpdump -nn -tt` output (the -q form is read
// too, without flags). ok is false for lines that are not IP packets (ARP,
// banners, summary lines).
func ParseLine(line, iface, dir string) (Packet, bool) {
	f := strings.Fields(line)
	if len(f) < 5 || (f[1] != "IP" && f[1] != "IP6") || f[3] != ">" {
		return Packet{}, false
	}
	ts, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return Packet{}, false
	}
	dst := strings.TrimSuffix(f[4], ":")
	if dst == f[4] {
		return Packet{}, false
	}
	rest := strings.Join(f[5:], " ")
	p := Packet{Time: ts, Iface: iface, Dir: dir}
	hasPort := true
	switch {
	case strings.HasPrefix(rest, "ICMP6"):
		p.Proto, hasPort = "icmp6", false
		p.ICMP = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(rest, "ICMP6"), ","))
	case strings.HasPrefix(rest, "ICMP"):
		p.Proto, hasPort = "icmp", false
		p.ICMP = strings.TrimSpace(strings.TrimPrefix(rest, "ICMP"))
	case strings.HasPrefix(rest, "Flags ["):
		p.Proto = "tcp"
		if e := strings.Index(rest, "]"); e > 7 {
			p.Flags = rest[7:e]
		}
	case strings.HasPrefix(rest, "tcp"):
		p.Proto = "tcp"
	case strings.HasPrefix(rest, "BOOTP/DHCP"): // tcpdump decodes UDP 67/68 as BOOTP/DHCP: still a UDP packet with ports (R-DHCP-15)
		p.Proto = "udp"
	case strings.HasPrefix(rest, "UDP"), strings.HasPrefix(rest, "udp"):
		p.Proto = "udp"
	default:
		p.Proto, hasPort = "other", false
	}
	if i := strings.LastIndex(rest, "length "); i >= 0 {
		n := rest[i+7:]
		if j := strings.IndexAny(n, ": ,"); j >= 0 {
			n = n[:j]
		}
		p.Length, _ = strconv.Atoi(n)
	} else if strings.HasPrefix(rest, "tcp ") {
		p.Length, _ = strconv.Atoi(strings.Fields(rest)[1])
	}
	var ok1, ok2 bool
	p.Src, p.SrcPort, ok1 = splitAddr(f[2], hasPort)
	p.Dst, p.DstPort, ok2 = splitAddr(dst, hasPort)
	if !ok1 || !ok2 {
		return Packet{}, false
	}
	return p, true
}

// splitAddr splits "10.0.0.1.443" or "fd00::1.443" at the last dot when the
// protocol has ports.
func splitAddr(s string, hasPort bool) (netip.Addr, int, bool) {
	port := 0
	if hasPort {
		i := strings.LastIndex(s, ".")
		if i < 0 {
			return netip.Addr{}, 0, false
		}
		n, err := strconv.Atoi(s[i+1:])
		if err != nil || n < 0 || n > 65535 {
			return netip.Addr{}, 0, false
		}
		port, s = n, s[:i]
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	return a, port, true
}

// ParseOutput reads tcpdump output and returns the packets it can parse, at
// most limit (0 is MaxPackets).
func ParseOutput(r io.Reader, iface, dir string, limit int) []Packet {
	if limit <= 0 {
		limit = MaxPackets
	}
	var out []Packet
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	for sc.Scan() && len(out) < limit {
		if p, ok := ParseLine(sc.Text(), iface, dir); ok {
			out = append(out, p)
		}
	}
	return out
}
