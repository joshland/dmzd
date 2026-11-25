// SPDX-License-Identifier: GPL-2.0-only

package check

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// get walks a loaded document (config.Parse) by keys; a missing key or a non-mapping on the way is nil.
func get(v any, path ...string) any {
	for _, k := range path {
		m, ok := v.(*config.Map)
		if !ok || m == nil {
			return nil
		}
		v, _ = m.Get(k)
	}
	return v
}

// list is the value at path as a list (nil when it is not one).
func list(v any, path ...string) []any {
	l, _ := get(v, path...).([]any)
	return l
}

// lans is the lan section as a list: schema 2 allows one zone as a mapping (`lan: {...}`) or several as a list.
func lans(doc any) []any {
	switch v := get(doc, "lan").(type) {
	case []any:
		return v
	case *config.Map:
		return []any{v}
	}
	return nil
}

// str is a scalar as text: "" for nil, the YAML scalar otherwise; a list is its items joined with ", ".
func str(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case []any:
		var s []string
		for _, i := range x {
			s = append(s, str(i))
		}
		return strings.Join(s, ", ")
	default:
		return fmt.Sprint(x)
	}
}

// on is a YAML boolean with a default.
func on(v any, def bool) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return def
}

// network is the network of an interface address ("10.0.0.1/24" is 10.0.0.0/24); false when it is not one.
func network(addr string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(addr)
	if err != nil {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

// host is the address part of an interface address or a plain address ("10.0.0.1/24" is 10.0.0.1).
func host(addr string) string {
	h, _, _ := strings.Cut(strings.TrimSpace(addr), "/")
	return h
}

// canonNet writes a network the way `ip` and `nft` print it: a host route without /32 (/128).
func canonNet(s string) string {
	s = strings.TrimSpace(s)
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return s
	}
	p = p.Masked()
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// canonRange writes a DHCP range as "lo - hi" whatever the spacing.
func canonRange(s string) string {
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(lo) + " - " + strings.TrimSpace(hi)
}

// sortedKeys is the keys of a map in order.
func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
