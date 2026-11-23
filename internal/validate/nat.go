// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
	"strings"
)

// NAT rules (schema v2; docs/dev/design/routing-nat-v2.md S2, Q-FW-9, Q-FW-10): source-restricted port forwards, SNAT by destination,
// and static source ports on a SNAT rule. Each key is v2 only (R-NAT-4).

// v2Keys refuses the schema v2 keys of a forward or SNAT rule in a v1 document: "<path>.<key>: needs schema_version: 2" (R-NAT-4).
func (r *run) v2Keys(path string, d dict, keys ...string) {
	if r.v2() {
		return
	}
	for _, k := range keys {
		if has(d, k) {
			r.err(path+"."+k, "needs schema_version: 2")
		}
	}
}

// natFrom reads a port forward's `from` (R-NAT-1): a non-empty list of IPv4 CIDRs. Absent means any source (nil, ""). The key names the
// source set, so that forwards for other sources on the same port do not count as duplicates.
func (r *run) natFrom(path string, d dict) ([]netip.Prefix, string) {
	v := get(d, "from")
	if v == nil || !r.v2() {
		return nil, ""
	}
	l, ok := v.([]any)
	if !ok || len(l) == 0 {
		r.err(path+".from", "must be a non-empty list of IPv4 CIDRs")
		return nil, ""
	}
	var out []netip.Prefix
	var key []string
	for i, x := range l {
		p, ok := chk(r, fmt.Sprintf("%s.from[%d]", path, i), parseNet4s(x, true))
		if ok {
			out = append(out, p)
			key = append(key, p.String())
		}
	}
	return out, strings.Join(key, ",")
}

// natTo reads a SNAT rule's `to` (R-NAT-2): one IPv4 CIDR matched as the destination; nil when absent.
func (r *run) natTo(path string, d dict) *netip.Prefix {
	if !r.v2() || get(d, "to") == nil {
		return nil
	}
	p, ok := chk(r, path+".to", parseNet4s(get(d, "to"), true))
	if !ok {
		return nil
	}
	return &p
}

// natStatic checks `static_ports` and `ports` of a SNAT rule (R-NAT-3, Q-FW-10) and reports whether the rule keeps the source ports.
// ports needs static_ports; static_ports needs ports unless the rule's source (src) is one host.
func (r *run) natStatic(path string, d dict, src []netip.Prefix) bool {
	sp := get(d, "static_ports")
	if sp != nil && !isBool(sp) {
		r.err(path+".static_ports", "must be true or false")
		return false
	}
	static := sp == true
	if !r.v2() {
		return false
	}
	if has(d, "ports") && !static {
		r.err(path+".ports", "needs static_ports: true")
	}
	if !static {
		return false
	}
	if has(d, "ports") {
		if e := parsePorts(get(d, "ports")); e != "" {
			r.err(path+".ports", e)
		}
	} else if len(src) > 0 && !(len(src) == 1 && src[0].Bits() == 32) {
		r.err(path+".static_ports", "needs ports (a list of ports or 'low-high' ranges) unless from is one host")
	}
	return static
}
