// SPDX-License-Identifier: GPL-2.0-only

// Package capture builds a bounded, targeted packet capture from typed
// fields, parses its output and turns the packets into findings (R-AI-12).
// It never uses a shell and never takes a tcpdump expression from a caller.
package capture

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Hard caps and defaults. A value above a cap is refused, not clamped.
const (
	DefaultPackets = 100
	MaxPackets     = 500
	DefaultSeconds = 10
	MaxSeconds     = 30
	DefaultSnap    = 96
	MaxSnap        = 128
	MaxHosts       = 4
	MaxPorts       = 4
)

// Spec is the typed filter of one capture.
type Spec struct {
	Interface  string
	Hosts      []netip.Addr
	Ports      []int
	Proto      string // tcp, udp, icmp, icmp6, any (empty is any)
	Direction  string // in, out, both (empty is both)
	MaxPackets int    // 0 is DefaultPackets
	MaxSeconds int    // 0 is DefaultSeconds
	SnapLen    int    // 0 is DefaultSnap
}

var ifaceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)

// Validate checks the spec against the list of known interfaces. It is the only
// gate between a client and the argv.
func (s Spec) Validate(known []string) error {
	if !ifaceRe.MatchString(s.Interface) || !slices.Contains(known, s.Interface) {
		return fmt.Errorf("interface %q is not one of the configured interfaces", s.Interface)
	}
	if len(s.Hosts) == 0 && len(s.Ports) == 0 {
		return fmt.Errorf("a capture must name at least a host or a port")
	}
	if len(s.Hosts) > MaxHosts {
		return fmt.Errorf("at most %d hosts", MaxHosts)
	}
	for _, h := range s.Hosts {
		if !h.IsValid() || h.Zone() != "" || h.IsUnspecified() || h.IsMulticast() {
			return fmt.Errorf("host %q is not a usable unicast address", h)
		}
	}
	if len(s.Ports) > MaxPorts {
		return fmt.Errorf("at most %d ports", MaxPorts)
	}
	for _, p := range s.Ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("port %d is out of range", p)
		}
	}
	switch s.proto() {
	case "tcp", "udp", "any":
	case "icmp", "icmp6":
		if len(s.Ports) > 0 {
			return fmt.Errorf("ports do not apply to %s", s.proto())
		}
	default:
		return fmt.Errorf("protocol %q is not tcp, udp, icmp, icmp6 or any", s.Proto)
	}
	if s.dir() == "" {
		return fmt.Errorf("direction %q is not in, out or both", s.Direction)
	}
	if s.MaxPackets < 0 || s.MaxPackets > MaxPackets {
		return fmt.Errorf("max_packets must be 1 to %d", MaxPackets)
	}
	if s.MaxSeconds < 0 || s.MaxSeconds > MaxSeconds {
		return fmt.Errorf("max_seconds must be 1 to %d", MaxSeconds)
	}
	if s.SnapLen < 0 || s.SnapLen > MaxSnap {
		return fmt.Errorf("snap_len must be 1 to %d", MaxSnap)
	}
	return nil
}

func (s Spec) proto() string {
	if s.Proto == "" {
		return "any"
	}
	return s.Proto
}

// dir returns the tcpdump -Q word, or "" for an unknown direction.
func (s Spec) dir() string {
	switch s.Direction {
	case "", "both":
		return "inout"
	case "in", "out":
		return s.Direction
	}
	return ""
}

func orDefault(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

// Timeout is how long the caller lets the process run: the seconds cap plus a
// short grace for tcpdump to flush and exit.
func (s Spec) Timeout() time.Duration {
	return time.Duration(orDefault(s.MaxSeconds, DefaultSeconds)+2) * time.Second
}

// Argv returns the argument vector of a bounded tcpdump (element 0 is the
// program name, to be run without a shell). The filter is one argument built
// from validated tokens only; headers only (no -x, -X, -w).
func (s Spec) Argv(known []string) ([]string, error) {
	if err := s.Validate(known); err != nil {
		return nil, err
	}
	argv := []string{
		"tcpdump", "-nn", "-tt", "-l", "-p",
		"-i", s.Interface,
		"-Q", s.dir(),
		"-c", strconv.Itoa(orDefault(s.MaxPackets, DefaultPackets)),
		"-s", strconv.Itoa(orDefault(s.SnapLen, DefaultSnap)),
		"--",
	}
	var parts []string
	if p := s.proto(); p != "any" {
		parts = append(parts, p)
	}
	if len(s.Hosts) > 0 {
		var w []string
		for _, h := range s.Hosts {
			w = append(w, "host "+h.String())
		}
		parts = append(parts, "("+strings.Join(w, " or ")+")")
	}
	if len(s.Ports) > 0 {
		var w []string
		for _, p := range s.Ports {
			w = append(w, "port "+strconv.Itoa(p))
		}
		parts = append(parts, "("+strings.Join(w, " or ")+")")
	}
	return append(argv, strings.Join(parts, " and ")), nil
}
