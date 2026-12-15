// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// R-WEB-74: in workstation mode with a loopback-only listener, the admin's own account needs no login code. The code still guards every
// other way in: another account on the same machine, a host name that is not a loopback address (DNS rebinding), a node's webbs.

// socketConnKey marks a request that came over the unix socket (mode 0600 in a 0700 folder: only this account reaches it).
type socketConnKey struct{}

func markSocket(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, socketConnKey{}, true)
}

// ownAccount reports whether the request needs no code (R-WEB-74): workstation mode, a loopback listener, and either the unix socket or a
// loopback TCP peer that names a loopback host and whose socket belongs to this process's user.
func (s *Server) ownAccount(r *http.Request) bool {
	if !s.opt.Workstation || !s.loopbackListen() {
		return false
	}
	if v, _ := r.Context().Value(socketConnKey{}).(bool); v {
		return true
	}
	if !loopbackHost(r.Host) {
		return false
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !peer.Addr().Unmap().IsLoopback() {
		return false
	}
	la, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if la == nil {
		return false
	}
	local, err := netip.ParseAddrPort(la.String())
	if err != nil {
		return false
	}
	uidOf := s.peerUID
	if uidOf == nil {
		uidOf = func(p, l netip.AddrPort) (int, bool) { return peerUID(os.ReadFile, p, l) }
	}
	uid, ok := uidOf(peer, local)
	return ok && uid == os.Getuid()
}

func (s *Server) loopbackListen() bool {
	host, _, err := net.SplitHostPort(s.opt.Listen)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// loopbackHost: the Host header is a loopback address or "localhost" (a rebound outside name is not, and gets the login page).
func loopbackHost(h string) bool {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

// peerUID finds the user that owns the client end of a loopback TCP connection: the row of /proc/net/tcp (or tcp6) whose local end is the
// peer and whose remote end is this server. Unknown (no row, no /proc) is false, and the caller then asks for the code.
func peerUID(read func(string) ([]byte, error), peer, local netip.AddrPort) (int, bool) {
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := read(f)
		if err != nil {
			continue
		}
		v6 := strings.HasSuffix(f, "6")
		lp, rp := procAddr(peer, v6), procAddr(local, v6)
		if lp == "" || rp == "" {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) < 8 || !strings.EqualFold(fs[1], lp) || !strings.EqualFold(fs[2], rp) {
				continue
			}
			if uid, err := strconv.Atoi(fs[7]); err == nil {
				return uid, true
			}
		}
	}
	return 0, false
}

// procAddr writes an address as /proc/net/tcp does: each 32-bit word of the address in the host's byte order, then the port, in hex.
// For tcp an IPv4 address only; for tcp6 the 16-byte form (an IPv4 peer of a dual-stack socket shows there as ::ffff:a.b.c.d).
func procAddr(ap netip.AddrPort, v6 bool) string {
	a := ap.Addr()
	var raw []byte
	switch {
	case !v6 && a.Unmap().Is4():
		b := a.Unmap().As4()
		raw = b[:]
	case v6:
		b := a.As16()
		raw = b[:]
	default:
		return ""
	}
	var sb strings.Builder
	for i := 0; i < len(raw); i += 4 {
		fmt.Fprintf(&sb, "%08X", binary.NativeEndian.Uint32(raw[i:i+4]))
	}
	fmt.Fprintf(&sb, ":%04X", ap.Port())
	return sb.String()
}
