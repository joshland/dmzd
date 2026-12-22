// SPDX-License-Identifier: GPL-2.0-only

// Package anon removes identities from the text of a diagnostic report and keeps the relationships a developer needs (R-CLI-42, Q-DIAG-1).
//
// MAC addresses keep their vendor prefix (not when strict) and get a keyed pseudonym for the rest. IP addresses are mapped prefix-preserving:
// two addresses that shared a prefix still do. Names the collector registers are replaced. Everything is keyed by a random key held in memory, so
// the mapping cannot be reversed without it. Leaks reports the kinds of raw identifiers that are still in a text: a report is written only when
// there are none.
package anon

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// Anonymizer maps one report. It is not safe for concurrent use.
type Anonymizer struct {
	key    []byte
	strict bool
	keep   bool // KeepHost: host bits stay (R-MIG-22)

	rawMAC, rawIP, rawName map[string]bool   // identifiers that were replaced (lower case, canonical)
	made                   map[string]bool   // values this anonymizer produced
	addrs                  map[string]string // pseudonym -> the original, for every IP and MAC address replaced (Addresses)
	names                  []string
	nameMap                map[string]string
	perm                   map[byte]byte
}

// New returns an anonymizer keyed with key (32 random bytes per report). Strict also hides the vendor prefix of MAC addresses.
func New(key []byte, strict bool) *Anonymizer {
	return &Anonymizer{key: append([]byte(nil), key...), strict: strict, rawMAC: map[string]bool{}, rawIP: map[string]bool{}, rawName: map[string]bool{},
		made: map[string]bool{}, nameMap: map[string]string{}, addrs: map[string]string{}}
}

// KeepHost makes the IP mapping keep what a configuration needs to stay valid (R-MIG-22): the last octet of a public IPv4 address, the last two
// of a private or shared one (10/8, 172.16/12, 192.168/16, 100.64/10: so a DHCP pool keeps its order up to a /16, and 192.168.x.y stays as it is),
// the interface id of an IPv6 address whose interface id is small (::1, ::fe), and, for an address written as a CIDR (10.77.0.0/16), every bit
// after the prefix length. The bits before stay prefix-preserving, so a host is still inside its mapped network and a network address is still
// one. A mapping cannot keep both prefixes and order, so a range across a public /24 can come out reversed. diag does not use it.
func (a *Anonymizer) KeepHost() { a.keep = true }

// Addresses returns each IP and MAC address replaced so far by its pseudonym (the mapped address -> the original), so the owner of the key can
// read a scrubbed report against the real network (R-MIG-22). It is as private as the original.
func (a *Anonymizer) Addresses() map[string]string {
	m := make(map[string]string, len(a.addrs))
	for p, raw := range a.addrs {
		m[p] = raw
	}
	return m
}

// Names returns each registered name by its pseudonym (name-1 -> the original, lower case).
func (a *Anonymizer) Names() map[string]string {
	m := map[string]string{}
	for raw, p := range a.nameMap {
		m[p] = raw
	}
	return m
}

func (a *Anonymizer) mac(tag string, data ...byte) []byte {
	h := hmac.New(sha256.New, a.key)
	h.Write([]byte(tag))
	h.Write(data)
	return h.Sum(nil)
}

// ---- names

// AddName registers a name (a hostname, a domain, a DHCP client name) to be replaced wherever it appears, whole words only, whatever the case.
func (a *Anonymizer) AddName(n string) {
	n = strings.TrimSpace(n)
	l := strings.ToLower(n)
	if l == "" {
		return
	}
	if _, ok := a.nameMap[l]; ok {
		return
	}
	a.addName(l, fmt.Sprintf("name-%d", len(a.nameMap)+1))
}

// AddNameAs registers a name with the pseudonym it is replaced by; a name already registered keeps its first pseudonym. NameCount says how
// many there are, so a caller can number its own.
func (a *Anonymizer) AddNameAs(n, pseudonym string) {
	l := strings.ToLower(strings.TrimSpace(n))
	if l == "" {
		return
	}
	if _, ok := a.nameMap[l]; ok {
		return
	}
	a.addName(l, pseudonym)
}

// NameCount is the number of names registered.
func (a *Anonymizer) NameCount() int { return len(a.nameMap) }

func (a *Anonymizer) addName(l, pseudonym string) {
	a.nameMap[l] = pseudonym
	a.rawName[l] = true
	a.names = append(a.names, l)
	sort.Slice(a.names, func(i, j int) bool { return len(a.names[i]) > len(a.names[j]) })
}

func wordByte(b byte) bool {
	return b == '_' || b == '-' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// replaceNames replaces every registered name, longest first, where it is not part of a longer word.
func (a *Anonymizer) replaceNames(s string) string {
	for _, n := range a.names {
		low := strings.ToLower(s)
		var b strings.Builder
		i := 0
		for {
			j := strings.Index(low[i:], n)
			if j < 0 {
				break
			}
			j += i
			end := j + len(n)
			if (j > 0 && wordByte(s[j-1])) || (end < len(s) && wordByte(s[end])) {
				b.WriteString(s[i:end])
				i = end
				continue
			}
			b.WriteString(s[i:j])
			b.WriteString(a.nameMap[n])
			i = end
		}
		b.WriteString(s[i:])
		s = b.String()
	}
	return s
}

// ---- tokens

func tokenByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == ':' || c == '.' || c == '-'
}

var macRe = regexp.MustCompile(`^[0-9a-fA-F]{2}([:-][0-9a-fA-F]{2}){5}$`)

// scan calls fn for every address-like token of s and replaces it with fn's answer (the empty string keeps the token). pfx is the number after a
// slash that follows the token directly (10.0.0.0/8 gives 8), or -1.
func scan(s string, fn func(core string, pfx int) string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if !tokenByte(s[i]) {
			b.WriteByte(s[i])
			i++
			continue
		}
		j := i
		for j < len(s) && tokenByte(s[j]) {
			j++
		}
		tok := s[i:j]
		lead := len(tok) - len(strings.TrimLeft(tok, ".:-"))
		core := strings.TrimRight(tok[lead:], ".:-")
		trail := len(tok) - lead - len(core)
		// "::" and "::1" start with colons that belong to the address
		if lead > 0 && strings.HasPrefix(tok[:lead], "::") && strings.Count(tok[:lead], ":") == lead {
			lead = 0
			core = strings.TrimRight(tok, ".:-")
			trail = len(tok) - len(core)
		}
		// "2001:db8::" ends with colons that belong to the address too
		if trail >= 2 && strings.HasSuffix(tok, "::") {
			if _, err := netip.ParseAddr(tok[lead:]); err == nil {
				core, trail = tok[lead:], 0
			}
		}
		if core != "" && strings.Contains(core, "-") && !macRe.MatchString(core) {
			// a range (10.0.0.1-10.0.0.9): each end is an address of its own
			parts := strings.Split(core, "-")
			changed := false
			for k, p := range parts {
				pfx := -1
				if k == len(parts)-1 {
					pfx = prefixAfter(s, j, trail)
				}
				if p != "" {
					if r := fn(p, pfx); r != "" {
						parts[k], changed = r, true
					}
				}
			}
			if changed {
				b.WriteString(tok[:lead] + strings.Join(parts, "-") + tok[len(tok)-trail:])
			} else {
				b.WriteString(tok)
			}
		} else if core == "" {
			b.WriteString(tok)
		} else if r := fn(core, prefixAfter(s, j, trail)); r != "" {
			b.WriteString(tok[:lead] + r + tok[len(tok)-trail:])
		} else {
			b.WriteString(tok)
		}
		i = j
	}
	return b.String()
}

// Text anonymizes a text: names, then MAC and IP addresses.
func (a *Anonymizer) Text(s string) string {
	s = a.replaceNames(s)
	return scan(s, a.token)
}

func (a *Anonymizer) token(core string, pfx int) string {
	if macRe.MatchString(core) {
		hw, err := parseMAC(core)
		if err != nil {
			return ""
		}
		out, changed := a.mapMAC(hw)
		if !changed {
			return ""
		}
		a.rawMAC[macText(hw, ':')] = true
		r := macText(out, sepOf(core))
		a.made[macText(out, ':')] = true
		a.addrs[macText(out, ':')] = macText(hw, ':')
		return r
	}
	ip, err := netip.ParseAddr(core)
	if err != nil || ip.Zone() != "" {
		return ""
	}
	if !a.keep {
		pfx = -1
	}
	out, changed := a.mapIP(ip, pfx)
	if !changed {
		return ""
	}
	a.rawIP[ip.String()] = true
	a.made[out.String()] = true
	a.addrs[out.String()] = ip.String()
	return out.String()
}

// Leaks lists the kinds of raw identifiers that are still in text ("mac", "ip", "name"), each once. It never returns a value.
func (a *Anonymizer) Leaks(text string) []string {
	found := map[string]bool{}
	low := strings.ToLower(text)
	for n := range a.rawName {
		for i := 0; ; {
			j := strings.Index(low[i:], n)
			if j < 0 {
				break
			}
			j += i
			end := j + len(n)
			if !(j > 0 && wordByte(text[j-1])) && !(end < len(text) && wordByte(text[end])) {
				found["name"] = true
				break
			}
			i = end
		}
	}
	scan(text, func(core string, pfx int) string {
		if macRe.MatchString(core) {
			if hw, err := parseMAC(core); err == nil {
				k := macText(hw, ':')
				if a.rawMAC[k] && !a.made[k] {
					found["mac"] = true
				}
			}
			return ""
		}
		if ip, err := netip.ParseAddr(core); err == nil {
			if a.keep && ip.Zone() == "" {
				if _, ch := a.mapIP(ip, pfx); !ch { // KeepHost leaves this one as it is (10.0.0.0/8): written so on purpose
					return ""
				}
			}
			k := ip.String()
			if a.rawIP[k] && !a.made[k] {
				found["ip"] = true
			}
		}
		return ""
	})
	var out []string
	for k := range found {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// prefixAfter reads the prefix length written right after a token ending at j ("/24"), or -1.
func prefixAfter(s string, j, trail int) int {
	if trail != 0 || j >= len(s) || s[j] != '/' {
		return -1
	}
	n, k := 0, j+1
	for ; k < len(s) && k < j+4 && s[k] >= '0' && s[k] <= '9'; k++ {
		n = n*10 + int(s[k]-'0')
	}
	if k == j+1 || (k < len(s) && s[k] >= '0' && s[k] <= '9') || n > 128 {
		return -1
	}
	return n
}

// ---- MAC

func parseMAC(s string) ([6]byte, error) {
	var hw [6]byte
	_, err := fmt.Sscanf(strings.ReplaceAll(s, "-", ":"), "%02x:%02x:%02x:%02x:%02x:%02x", &hw[0], &hw[1], &hw[2], &hw[3], &hw[4], &hw[5])
	return hw, err
}

func macText(hw [6]byte, sep byte) string {
	return fmt.Sprintf("%02x%c%02x%c%02x%c%02x%c%02x%c%02x", hw[0], sep, hw[1], sep, hw[2], sep, hw[3], sep, hw[4], sep, hw[5])
}

func sepOf(s string) byte {
	if strings.Contains(s, "-") {
		return '-'
	}
	return ':'
}

// eui64Text is the interface identifier of a MAC (modified EUI-64): the universal/local bit flipped, ff:fe in the middle.
func eui64Text(hw [6]byte) string {
	return fmt.Sprintf("%02x%02x:%02xff:fe%02x:%02x%02x", hw[0]^2, hw[1], hw[2], hw[3], hw[4], hw[5])
}

// mapMAC keeps multicast, broadcast and the zero address; otherwise the device part (and with strict the vendor part) is a keyed pseudonym.
func (a *Anonymizer) mapMAC(hw [6]byte) ([6]byte, bool) {
	if hw[0]&1 == 1 || hw == [6]byte{} {
		return hw, false
	}
	m := a.mac("mac", hw[:]...)
	out := hw
	copy(out[3:], m[:3])
	if a.strict {
		out[0] = hw[0]&0x03 | m[3]&0xfc // keep the multicast and locally-administered bits of the original
		out[1], out[2] = m[4], m[5]
	}
	if out == hw {
		out[5] ^= 1
	}
	return out, true
}

// ---- IP

// firstOctets whose /8 is wholly public; the others hold private, shared, link-local or special ranges and keep their first octet.
func (a *Anonymizer) octet(o byte) byte {
	if a.perm == nil {
		var pub []byte
		for i := 1; i <= 223; i++ {
			switch i {
			case 10, 100, 127, 169, 172, 192:
			default:
				pub = append(pub, byte(i))
			}
		}
		order := append([]byte(nil), pub...)
		sort.Slice(order, func(i, j int) bool {
			return string(a.mac("oct", order[i])) < string(a.mac("oct", order[j]))
		})
		a.perm = map[byte]byte{}
		for i, p := range pub {
			a.perm[p] = order[i]
		}
	}
	if m, ok := a.perm[o]; ok {
		return m
	}
	return o
}

// bitsOf maps the bits fixed..total of in prefix-preservingly: bit i flips by a keyed function of the original first i bits.
func (a *Anonymizer) mapBits(tag string, in []byte, fixed, total int) []byte {
	out := append([]byte(nil), in...)
	for i := fixed; i < total; i++ {
		prefix := make([]byte, len(in)+1)
		copy(prefix, in)
		prefix[len(in)] = byte(i)
		for b := i; b < len(in)*8; b++ { // zero the bits from i on, so the input is exactly the first i bits
			prefix[b/8] &^= 0x80 >> (b % 8)
		}
		if a.mac(tag, prefix...)[0]&1 == 1 {
			out[i/8] ^= 0x80 >> (i % 8)
		}
	}
	return out
}

// mapIP maps one address; pfx is its prefix length when it was written as a CIDR and KeepHost is on, else -1.
func (a *Anonymizer) mapIP(ip netip.Addr, pfx int) (netip.Addr, bool) {
	if ip.Is4In6() {
		v, ch := a.mapIP(ip.Unmap(), -1)
		if !ch {
			return ip, false
		}
		b := v.As4()
		return netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: b[0], 13: b[1], 14: b[2], 15: b[3]}), true
	}
	if ip.Is4() {
		return a.mapV4(ip, pfx)
	}
	return a.mapV6(ip, pfx)
}

func (a *Anonymizer) mapV4(ip netip.Addr, pfx int) (netip.Addr, bool) {
	b := ip.As4()
	switch {
	case b[0] == 0 || b[0] == 127 || b[0] >= 224 || (b[0] == 169 && b[1] == 254):
		return ip, false
	}
	limit := 32
	if a.keep {
		limit = 24
		if pfx >= 0 && pfx < limit {
			limit = pfx
		}
	}
	fixed := 8
	out := a.mapBits("v4", b[:], 8, limit)
	switch {
	case b[0] == 10:
	case b[0] == 172 && b[1]&0xf0 == 16:
		fixed = 12
	case b[0] == 192 && b[1] == 168:
		fixed = 16
	case b[0] == 100 && b[1]&0xc0 == 64:
		fixed = 10
	}
	if a.keep && fixed != 8 || a.keep && b[0] == 10 { // a private or shared address: the last two octets stay, so pools and subnets up to /16 keep their order
		if limit > 16 {
			limit = 16
		}
	}
	if a.keep && limit <= fixed { // 10.0.0.0/8, 192.168.0.0/16, 192.168.5.1: nothing of the network is particular to this site
		return ip, false
	}
	if fixed != 8 {
		out = a.mapBits("v4", b[:], fixed, limit)
	}
	if fixed == 8 && b[0] != 10 && b[0] != 100 && b[0] != 169 && b[0] != 172 && b[0] != 192 {
		out[0] = a.octet(b[0])
	}
	r := netip.AddrFrom4([4]byte(out))
	if r == ip {
		out[(limit-1)/8] ^= 0x80 >> ((limit - 1) % 8)
		r = netip.AddrFrom4([4]byte(out))
	}
	return r, true
}

func (a *Anonymizer) mapV6(ip netip.Addr, pfx int) (netip.Addr, bool) {
	b := ip.As16()
	if ip.IsUnspecified() || ip.IsLoopback() || b[0] == 0xff {
		return ip, false
	}
	if a.keep && !(b[0] == 0xfe && b[1]&0xc0 == 0x80) {
		return a.mapV6Keep(ip, pfx)
	}
	var out []byte
	switch {
	case b[0] == 0xfe && b[1]&0xc0 == 0x80: // link-local: the prefix stays, the interface id follows the MAC or is keyed
		out = append([]byte(nil), b[:]...)
		a.iid(out, b[:])
	case b[0]&0xfe == 0xfc: // ULA
		out = a.mapBits("v6", b[:], 8, 128)
	case b[0]&0xe0 == 0x20: // global unicast
		out = a.mapBits("v6", b[:], 3, 128)
	default:
		out = a.mapBits("v6", b[:], 0, 128)
	}
	if isEUI64(b[:]) { // SLAAC: the interface id carries the MAC, so it follows the MAC mapping
		a.iid(out, b[:])
	}
	r := netip.AddrFrom16([16]byte(out))
	if r == ip {
		out[15] ^= 1
		r = netip.AddrFrom16([16]byte(out))
	}
	return r, true
}

// mapV6Keep is mapV6 under KeepHost: the bits up to the prefix length (a CIDR) or up to a small interface id are mapped and the rest stay; a
// full interface id is replaced whatever the prefix length (EUI-64 by the MAC mapping, any other keyed).
func (a *Anonymizer) mapV6Keep(ip netip.Addr, pfx int) (netip.Addr, bool) {
	b := ip.As16()
	fixed := 0
	switch {
	case b[0]&0xfe == 0xfc:
		fixed = 8
	case b[0]&0xe0 == 0x20:
		fixed = 3
	}
	small := b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 && b[12] == 0 && b[13] == 0
	limit := 128
	switch {
	case pfx >= 0:
		limit = pfx
	case small:
		limit = 64
	}
	if limit <= fixed {
		return ip, false
	}
	if !small && limit > 64 {
		limit = 64
	}
	out := a.mapBits("v6", b[:], fixed, limit)
	if !small { // a full interface id: an EUI-64 follows the mapped MAC, any other is keyed (as without KeepHost)
		a.iid(out, b[:])
	}
	r := netip.AddrFrom16([16]byte(out))
	if r == ip {
		out[(limit-1)/8] ^= 0x80 >> ((limit - 1) % 8)
		r = netip.AddrFrom16([16]byte(out))
	}
	return r, true
}

func isEUI64(b []byte) bool { return b[11] == 0xff && b[12] == 0xfe }

// iid rewrites the interface id (the last 8 bytes) of out from the original in: an EUI-64 follows the mapped MAC, anything else is keyed.
func (a *Anonymizer) iid(out, in []byte) {
	if isEUI64(in) {
		hw := [6]byte{in[8] ^ 2, in[9], in[10], in[13], in[14], in[15]}
		a.rawMAC[macText(hw, ':')] = true
		m, _ := a.mapMAC(hw)
		a.made[macText(m, ':')] = true
		copy(out[8:], []byte{m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]})
		return
	}
	copy(out[8:], a.mac("iid", in...)[:8])
}
