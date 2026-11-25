// SPDX-License-Identifier: GPL-2.0-only

package check

import (
	"net/netip"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/parallel"
)

// The document helpers are the parallel package's (one reading of a loaded gateway.yml for the posture and the report).
var (
	get  = parallel.Get
	list = parallel.List
	lans = parallel.Lans
	str  = parallel.Str
	on   = parallel.On
	host = parallel.Host
)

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

var canonRange = parallel.CanonRange

// sortedKeys is the keys of a map in order.
func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
