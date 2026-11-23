// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"math/bits"
	"net/netip"
	"strconv"
	"strings"
)

// IP ranges (docs/dev/design/overlay-api-v2.md S4): wherever a rule takes an IPv4 CIDR for a policy (`to`, `from`) or a pinned source (`firewall.snat[].from`), it also
// takes a range `a.b.c.d-e.f.g.h`. A range is exactly the minimal list of CIDRs that covers it, so the renderers, the policy compiler and `vpn explain` only
// ever see CIDRs; the model expands a range into one entry per CIDR, in place.

// IsRange reports a value written as a range (a dash between two addresses).
func IsRange(v any) bool {
	s, ok := v.(string)
	return ok && strings.Contains(s, "-") && !strings.Contains(s, "/")
}

// RangeCIDRs is the minimal list of CIDRs covering lo..hi, in address order.
func RangeCIDRs(lo, hi netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	l, h := ip4u(lo), ip4u(hi)
	for l <= h {
		size := uint(32)
		if l != 0 {
			size = uint(bits.TrailingZeros32(l))
		}
		for size > 0 && uint64(l)+(uint64(1)<<size)-1 > uint64(h) {
			size--
		}
		out = append(out, netip.PrefixFrom(u4ip(l), 32-int(size)))
		next := uint64(l) + uint64(1)<<size
		if next > 0xFFFFFFFF {
			break
		}
		l = uint32(next)
	}
	return out
}

func ip4u(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func u4ip(u uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(u >> 24), byte(u >> 16), byte(u >> 8), byte(u)})
}

// ParseNetRange is ParseNet4Range for a target that may be an IPv6 CIDR too (R-VPN-32, R-VPN-16): a range stays IPv4.
func ParseNetRange(v any, strict bool) ([]netip.Prefix, string) {
	if IsRange(v) {
		return ParseNet4Range(v, strict)
	}
	if nonstr(v) {
		return nil, mustBeString
	}
	p, e := parseNetAny(pystrip(pystr(v)), strict)
	if e != "" {
		return nil, e
	}
	return []netip.Prefix{p}, ""
}

// ParseNet4Range reads a CIDR (as ParseNet4 with the given strictness) or a range into the list of CIDRs it stands for. The error is the text of the validation error.
func ParseNet4Range(v any, strict bool) ([]netip.Prefix, string) {
	if !IsRange(v) {
		r := parseNet4s(v, strict)
		if r.err != "" {
			return nil, r.err
		}
		return []netip.Prefix{r.v}, ""
	}
	a, b, _ := strings.Cut(v.(string), "-")
	lo, hi := parseIP4(strings.TrimSpace(a)), parseIP4(strings.TrimSpace(b))
	if lo.err != "" || hi.err != "" {
		return nil, "a range is 'first-last' with two IPv4 addresses"
	}
	if ip4u(lo.v) > ip4u(hi.v) {
		return nil, "the range starts after it ends"
	}
	return RangeCIDRs(lo.v, hi.v), ""
}

// ForwardPorts reads the `port` of a port forward: an integer 1-65535 (hi is 0), or a range 'low-high' with low < high. ok is false for anything else.
func ForwardPorts(v any) (lo, hi int64, ok bool) {
	switch x := v.(type) {
	case int64:
		return x, 0, x >= 1 && x <= 65535
	case string:
		a, b, found := strings.Cut(x, "-")
		if !found {
			return 0, 0, false
		}
		l, e1 := strconv.ParseInt(strings.TrimSpace(a), 10, 64)
		h, e2 := strconv.ParseInt(strings.TrimSpace(b), 10, 64)
		if e1 != nil || e2 != nil || l < 1 || h > 65535 || l >= h {
			return 0, 0, false
		}
		return l, h, true
	}
	return 0, 0, false
}
