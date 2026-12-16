// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"encoding/base64"
	"fmt"
	"math/big"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Patterns of R-VAL-4, anchored at both ends (\z: a trailing newline does not match).
var (
	// reFullHostname is a hostname written as a full name: labels of reHostname joined by dots, at most 63 characters, the kernel's limit for the
	// system hostname (R-VAL-20, Q-CFG-16)
	reFullHostname = regexp.MustCompile(`\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\z`)
	reHostname     = regexp.MustCompile(`\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z`)
	reDomain       = regexp.MustCompile(`\A([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z`)
	reIfname       = regexp.MustCompile(`\A[a-z][a-z0-9_-]{0,14}\z`)
	// R-VPN-2
	reNS       = regexp.MustCompile(`\A[a-z][a-z0-9-]{0,11}\z`)
	reRetain   = regexp.MustCompile(`\A[1-9][0-9]{0,3}[dh]\z`)
	reMAC      = regexp.MustCompile(`\A([0-9a-f]{2}:){5}[0-9a-f]{2}\z`)
	reWindow   = regexp.MustCompile(`\A([01][0-9]|2[0-3]):([0-5][0-9])-([01][0-9]|2[0-3]):([0-5][0-9])\z`)
	rePortPair = regexp.MustCompile(`\A[0-9]+-[0-9]+\z`)
)

var reserved = map[string]bool{"lan": true, "wan": true, "ha": true, "main": true, "local": true, "internet": true, "default": true}

func isReserved(s string) bool { return reserved[s] }

// pystrip is str.strip() (Unicode white space).
func pystrip(s string) string {
	return strings.TrimFunc(s, func(r rune) bool {
		return r == ' ' || (r >= '\t' && r <= '\r') || (r >= 0x1c && r <= 0x1f) || r == 0x85 || r == 0xa0 || r == 0x1680 ||
			(r >= 0x2000 && r <= 0x200a) || r == 0x2028 || r == 0x2029 || r == 0x202f || r == 0x205f || r == 0x3000
	})
}

// A parser reports its failure as the text of Python's ValueError (R-VAL-5).
type result[T any] struct {
	v   T
	err string
}

// iface is an IPv4 or IPv6 interface: the host address and its network.
type iface struct {
	ip  netip.Addr
	net netip.Prefix // masked
}

func (i iface) String() string { return i.ip.String() + "/" + strconv.Itoa(i.net.Bits()) }

func (i iface) isNetOrBroadcast() bool {
	return i.ip == i.net.Addr() || i.ip == lastAddr(i.net)
}

// lastAddr is the broadcast address of an IPv4 network (its last address).
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().AsSlice()
	for bit := p.Bits(); bit < len(a)*8; bit++ {
		a[bit/8] |= 0x80 >> (bit % 8)
	}
	r, _ := netip.AddrFromSlice(a)
	return r
}

func subnetOf(a, b netip.Prefix) bool {
	return a.Addr().Is4() == b.Addr().Is4() && b.Bits() <= a.Bits() && b.Contains(a.Addr())
}

// R-CFG-31: address parsing (whitespace stripped, Python ipaddress semantics)
func parseAddr4(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return netip.Addr{}, false
	}
	return a, true
}

func parseAnyAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a, true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// prefixLen reads the part after "/" (_make_netmask): digits, or for IPv4 a netmask or a host mask.
func prefixLen(s string, v4 bool) (int, bool) {
	max := 128
	if v4 {
		max = 32
	}
	if allDigits(s) {
		n, err := strconv.Atoi(s)
		if err != nil || n > max {
			return 0, false
		}
		return n, true
	}
	if !v4 {
		return 0, false
	}
	a, ok := parseAddr4(s)
	if !ok {
		return 0, false
	}
	b := a.As4()
	x := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	for _, m := range []uint32{x, ^x} {
		ones := 0
		for ones < 32 && m&(1<<(31-ones)) != 0 {
			ones++
		}
		if ones == 32 || m<<ones == 0 {
			return ones, true
		}
	}
	return 0, false
}

// splitNet parses "addr[/mask]" of either family: the address, the prefix length, and whether it parsed.
func splitNet(s string) (netip.Addr, int, bool) {
	parts := strings.Split(s, "/")
	if len(parts) > 2 {
		return netip.Addr{}, 0, false
	}
	a, ok := parseAnyAddr(parts[0])
	if !ok {
		return netip.Addr{}, 0, false
	}
	bits := a.BitLen()
	if len(parts) == 2 {
		if bits, ok = prefixLen(parts[1], a.Is4()); !ok {
			return netip.Addr{}, 0, false
		}
	}
	return a, bits, true
}

const mustBeString = "must be a string"

func parseIface4(v any) result[iface] {
	if nonstr(v) {
		return result[iface]{err: mustBeString}
	}
	raw := pystr(v)
	if !strings.Contains(raw, "/") {
		return result[iface]{err: "expected address with prefix, e.g. 10.0.0.1/24"}
	}
	s := pystrip(raw)
	a, bits, ok := splitNet(s)
	if !ok {
		return result[iface]{err: reprStr(s) + " does not appear to be an IPv4 or IPv6 interface"}
	}
	if !a.Is4() {
		return result[iface]{err: "IPv4 only in v1"}
	}
	return result[iface]{v: iface{a, netip.PrefixFrom(a, bits).Masked()}}
}

func parseIface6(v any) result[iface] {
	if nonstr(v) {
		return result[iface]{err: mustBeString}
	}
	raw := pystr(v)
	if !strings.Contains(raw, "/") {
		return result[iface]{err: "expected address with prefix, e.g. 2001:db8:1::1/64"}
	}
	s := pystrip(raw)
	a, bits, ok := splitNet(s)
	if !ok {
		return result[iface]{err: reprStr(s) + " does not appear to be an IPv4 or IPv6 interface"}
	}
	if !a.Is6() {
		return result[iface]{err: "expected an IPv6 address"}
	}
	return result[iface]{v: iface{a, netip.PrefixFrom(a, bits).Masked()}}
}

func addrErr(s string) string { return reprStr(s) + " does not appear to be an IPv4 or IPv6 address" }

func parseIP4(v any) result[netip.Addr] {
	if nonstr(v) {
		return result[netip.Addr]{err: mustBeString}
	}
	s := pystrip(pystr(v))
	a, ok := parseAnyAddr(s)
	if !ok {
		return result[netip.Addr]{err: addrErr(s)}
	}
	if !a.Is4() {
		return result[netip.Addr]{err: "IPv4 only in v1"}
	}
	return result[netip.Addr]{v: a}
}

func parseIP6(v any) result[netip.Addr] {
	if nonstr(v) {
		return result[netip.Addr]{err: mustBeString}
	}
	s := pystrip(pystr(v))
	a, ok := parseAnyAddr(s)
	if !ok {
		return result[netip.Addr]{err: addrErr(s)}
	}
	if !a.Is6() {
		return result[netip.Addr]{err: "expected an IPv6 address"}
	}
	return result[netip.Addr]{v: a}
}

func parseAddr(v any) result[netip.Addr] {
	if nonstr(v) {
		return result[netip.Addr]{err: mustBeString}
	}
	s := pystrip(pystr(v))
	a, ok := parseAnyAddr(s)
	if !ok {
		return result[netip.Addr]{err: addrErr(s)}
	}
	return result[netip.Addr]{v: a}
}

// parseNet reads a network; strict refuses host bits (P-NET4 / P-NET6 / the policy targets, which are not strict).
func parseNetAny(s string, strict bool) (netip.Prefix, string) {
	a, bits, ok := splitNet(s)
	if !ok {
		return netip.Prefix{}, reprStr(s) + " does not appear to be an IPv4 or IPv6 network"
	}
	p := netip.PrefixFrom(a, bits)
	if strict && p.Masked() != p {
		return netip.Prefix{}, p.String() + " has host bits set"
	}
	return p.Masked(), ""
}

func parseNet4(v any) result[netip.Prefix] { return parseNet4s(v, true) }

func parseNet4s(v any, strict bool) result[netip.Prefix] {
	if nonstr(v) {
		return result[netip.Prefix]{err: mustBeString}
	}
	p, e := parseNetAny(pystrip(pystr(v)), strict)
	if e != "" {
		return result[netip.Prefix]{err: e}
	}
	if !p.Addr().Is4() {
		return result[netip.Prefix]{err: "IPv4 only in v1"}
	}
	return result[netip.Prefix]{v: p}
}

func parseNet6(v any) result[netip.Prefix] {
	if nonstr(v) {
		return result[netip.Prefix]{err: mustBeString}
	}
	p, e := parseNetAny(pystrip(pystr(v)), true)
	if e != "" {
		return result[netip.Prefix]{err: e}
	}
	if !p.Addr().Is6() {
		return result[netip.Prefix]{err: "expected an IPv6 prefix"}
	}
	return result[netip.Prefix]{v: p}
}

type ipRange struct{ lo, hi netip.Addr }

func parseRange(v any) result[ipRange] {
	if nonstr(v) {
		return result[ipRange]{err: mustBeString}
	}
	parts := strings.Split(pystr(v), "-")
	if len(parts) != 2 {
		return result[ipRange]{err: "expected 'first - last'"}
	}
	lo := parseIP4(pystrip(parts[0]))
	if lo.err != "" {
		return result[ipRange]{err: lo.err}
	}
	hi := parseIP4(pystrip(parts[1]))
	if hi.err != "" {
		return result[ipRange]{err: hi.err}
	}
	if lo.v.Compare(hi.v) > 0 {
		return result[ipRange]{err: "range start is after range end"}
	}
	return result[ipRange]{v: ipRange{lo.v, hi.v}}
}

func normMAC(v any) result[string] {
	if nonstr(v) {
		return result[string]{err: mustBeString}
	}
	m := strings.ReplaceAll(strings.ToLower(pystrip(pystr(v))), "-", ":")
	if !reMAC.MatchString(m) {
		return result[string]{err: "expected MAC like aa:bb:cc:dd:ee:ff"}
	}
	return result[string]{v: m}
}

func parseWGKey(v any) result[string] {
	if nonstr(v) {
		return result[string]{err: mustBeString}
	}
	t := pystrip(pystr(v))
	raw, err := base64.StdEncoding.Strict().DecodeString(t)
	if err != nil || len(t) != 44 || len(raw) != 32 {
		return result[string]{err: "not a WireGuard key (44-character base64)"}
	}
	return result[string]{v: t}
}

// R-CFG-32: an endpoint splits at the last colon; host and port both required
func parseEndpoint(v any) result[string] {
	if nonstr(v) {
		return result[string]{err: mustBeString}
	}
	s := pystr(v)
	i := strings.LastIndex(s, ":")
	if i <= 0 {
		return result[string]{err: "expected host:port"}
	}
	host, port := s[:i], s[i+1:]
	if n, err := strconv.Atoi(port); !allDigits(port) || err != nil || n < 1 || n > 65535 {
		return result[string]{err: "port must be 1-65535"}
	}
	if r := parseIP4(host); r.err != "" {
		if !reDomain.MatchString(strings.ToLower(host)) || allDigits(strings.ReplaceAll(host, ".", "")) {
			return result[string]{err: fmt.Sprintf("invalid host '%s' (IPv4 address or hostname)", host)}
		}
	}
	return result[string]{v: s}
}

func parsePorts(v any) string {
	l, ok := v.([]any)
	if !ok || len(l) == 0 {
		return "must be a non-empty list of ports or 'low-high' ranges"
	}
	for _, x := range l {
		var lo, hi *big.Int
		switch x := x.(type) {
		case int64, *big.Int:
			lo, _ = asBig(x)
			hi = lo
		case string:
			if !rePortPair.MatchString(x) {
				return "bad port " + pyrepr(x)
			}
			a, b, _ := strings.Cut(x, "-")
			lo, _ = new(big.Int).SetString(a, 10)
			hi, _ = new(big.Int).SetString(b, 10)
		default:
			return "bad port " + pyrepr(x)
		}
		if lo.Cmp(big.NewInt(1)) < 0 || lo.Cmp(hi) > 0 || hi.Cmp(big.NewInt(65535)) > 0 {
			return "port " + pyrepr(x) + " out of range 1-65535"
		}
	}
	return ""
}

// matchStr is _m: the regex match for a string key; anything but a string does not match (the key's usual error follows).
func matchStr(re *regexp.Regexp, v any) bool { return !nonstr(v) && re.MatchString(pystr(v)) }
