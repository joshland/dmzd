// SPDX-License-Identifier: GPL-2.0-only

package haadd

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
	"syscall"
	"time"
)

var randRead = rand.Read

// The wire match of R-CLI-78 (docs/contracts/ha-add.md section 4): the primary sends raw Ethernet frames, one role per NIC, and the secondary reports
// which of its NICs saw which role. A frame needs no IP address, so it works before either box has one on the segment, and an AF_PACKET socket is
// below netfilter, so dmzd's ruleset neither blocks nor logs it.

// EtherType is IEEE 802 Local Experimental EtherType 1.
const EtherType = 0x88B5

// probeMagic opens the payload so a stray 0x88B5 frame is never taken for a probe.
const probeMagic = "dmzd-ha-add/1"

// Roles a probe frame can name.
const (
	RoleLAN = "lan"
	RoleWAN = "wan"
	RoleHA  = "ha"
)

// encodeProbe builds a broadcast frame from src carrying the nonce (hex, the same in every frame of one run) and the role.
func encodeProbe(src net.HardwareAddr, nonce, role string) []byte {
	f := make([]byte, 0, 64)
	f = append(f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	f = append(f, src...)
	f = binary.BigEndian.AppendUint16(f, EtherType)
	f = append(f, []byte(probeMagic+" "+nonce+" "+role)...)
	for len(f) < 60 { // the minimum Ethernet frame without FCS
		f = append(f, 0)
	}
	return f
}

// decodeProbe reads a frame (untagged, or with one 802.1Q tag) and returns its nonce and role; ok is false for anything else.
func decodeProbe(f []byte) (nonce, role string, ok bool) {
	if len(f) < 14 {
		return "", "", false
	}
	off := 12
	if binary.BigEndian.Uint16(f[off:]) == 0x8100 && len(f) >= 18 {
		off += 4
	}
	if binary.BigEndian.Uint16(f[off:]) != EtherType {
		return "", "", false
	}
	p := string(bytes.TrimRight(f[off+2:], "\x00"))
	parts := strings.Fields(p)
	if len(parts) != 3 || parts[0] != probeMagic {
		return "", "", false
	}
	switch parts[2] {
	case RoleLAN, RoleWAN, RoleHA:
		return parts[1], parts[2], true
	}
	return "", "", false
}

// NewNonce is 8 random bytes as hex; tests replace it.
var NewNonce = func() string {
	b := make([]byte, 8)
	if _, err := randRead(b); err != nil {
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// sendProbes sends the role's frame out of iface every interval until stop is closed.
func sendProbes(iface, nonce, role string, interval time.Duration, stop <-chan struct{}) error {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(EtherType)))
	if err != nil {
		return fmt.Errorf("raw socket: %v", err)
	}
	defer syscall.Close(fd)
	to := &syscall.SockaddrLinklayer{Protocol: htons(EtherType), Ifindex: ifc.Index, Halen: 6}
	copy(to.Addr[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	frame := encodeProbe(ifc.HardwareAddr, nonce, role)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := syscall.Sendto(fd, frame, 0, to); err != nil {
			return fmt.Errorf("send on %s: %v", iface, err)
		}
		select {
		case <-stop:
			return nil
		case <-t.C:
		}
	}
}

// Heard is what the listener reports: per NIC of the secondary, the roles it saw (only frames with the run's nonce count).
type Heard map[string][]string

// listen records, for d, which NIC saw a probe frame with this nonce. It listens on every interface (ETH_P_ALL, so tagged frames are seen too).
func listen(nonce string, d time.Duration) (Heard, error) {
	const ethPAll = 0x0003
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(ethPAll)))
	if err != nil {
		return nil, fmt.Errorf("raw socket: %v", err)
	}
	defer syscall.Close(fd)
	tv := syscall.NsecToTimeval((200 * time.Millisecond).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return nil, err
	}
	seen := map[string]map[string]bool{}
	names := map[int]string{}
	buf := make([]byte, 2048)
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil || n <= 0 {
			continue
		}
		ll, ok := from.(*syscall.SockaddrLinklayer)
		if !ok || ll.Pkttype == 4 { // PACKET_OUTGOING: our own frames
			continue
		}
		got, role, ok := decodeProbe(buf[:n])
		if !ok || got != nonce {
			continue
		}
		name, ok := names[ll.Ifindex]
		if !ok {
			if ifc, err := net.InterfaceByIndex(ll.Ifindex); err == nil {
				name = ifc.Name
			}
			names[ll.Ifindex] = name
		}
		if seen[name] == nil {
			seen[name] = map[string]bool{}
		}
		seen[name][role] = true
	}
	out := Heard{}
	for n, rs := range seen {
		for r := range rs {
			out[n] = append(out[n], r)
		}
		sort.Strings(out[n])
	}
	return out, nil
}

// Match is the result of the wire match: for each role, the secondary NIC that saw it.
type Match map[string]string

// matchNICs turns what the secondary heard into one NIC per role. A role nobody heard, a role heard on two NICs, or a NIC that heard two roles (two
// segments bridged together) is an error that says what to check.
func matchNICs(h Heard, roles []string) (Match, []string) {
	m := Match{}
	var problems []string
	byRole := map[string][]string{}
	for nic, rs := range h {
		if len(rs) > 1 {
			problems = append(problems, fmt.Sprintf("the secondary's %s sees the primary's %s: those segments are bridged or on one switch VLAN; each must be its own", nic, strings.Join(rs, " and ")))
		}
		for _, r := range rs {
			byRole[r] = append(byRole[r], nic)
		}
	}
	for _, r := range roles {
		nics := byRole[r]
		sort.Strings(nics)
		switch len(nics) {
		case 0:
			problems = append(problems, fmt.Sprintf("no NIC of the secondary sees the primary's %s: cable it to the same %s", roleName(r), segName(r)))
		case 1:
			m[r] = nics[0]
		default:
			problems = append(problems, fmt.Sprintf("the primary's %s is seen on %s of the secondary: only one may be on that segment", roleName(r), strings.Join(nics, " and ")))
		}
	}
	return m, problems
}

func roleName(r string) string {
	switch r {
	case RoleLAN:
		return "LAN"
	case RoleWAN:
		return "WAN"
	}
	return "HA link"
}

func segName(r string) string {
	switch r {
	case RoleLAN:
		return "LAN switch"
	case RoleWAN:
		return "WAN segment (the ISP's modem or switch)"
	}
	return "HA cable (a direct cable between the two boxes)"
}
