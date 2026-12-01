// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// ownedPorts are the ports dmzd itself serves on a LAN interface: a firewall.local_ports entry may not open them (R-FW-41); the named service does.
var ownedPorts = []struct {
	proto string
	port  int64
	why   string
}{{"tcp", 53, "dns"}, {"udp", 53, "dns"}, {"udp", 67, "dhcp"}, {"tcp", 8443, "api"}, {"udp", 123, "ntp"}, {"tcp", 179, "bgp"}}

// zonesWithSSH names the LAN zones whose effective to_local (the zone's own list, else firewall.lan_to_local, default including ssh) has `ssh`.
func zonesWithSSH(cfg, fw dict, all []any) map[string]bool {
	has22 := func(v any) bool {
		l, _ := v.([]any)
		for _, s := range l {
			if isStr(s, "ssh") {
				return true
			}
		}
		return false
	}
	global := true // the default [ssh, dhcp, dns, icmp]
	if has(fw, "lan_to_local") {
		global = has22(get(fw, "lan_to_local"))
	}
	var lans []any
	if all != nil {
		lans = all
	} else if ll, ok := get(cfg, "lan").([]any); ok {
		lans = ll
	} else {
		lans = []any{get(cfg, "lan")}
	}
	out := map[string]bool{}
	for _, e := range lans {
		ed, ok := e.(dict)
		if !ok {
			continue
		}
		name := pystr(getd(ed, "name", "lan0"))
		if has(ed, "link") {
			name = pystr(getd(ed, "name", get(ed, "link")))
		}
		eff := global
		if _, isList := get(ed, "to_local").([]any); isList {
			eff = has22(get(ed, "to_local"))
		}
		if eff {
			out[name] = true
		}
	}
	return out
}

// checkLocalPorts validates firewall.local_ports (R-FW-41): proto tcp or udp, one port or a range, optional IPv4 `from` networks and optional `zones`
// (known LAN zone names), no duplicate, and no port dmzd serves itself. tcp 22 is allowed only where no targeted zone has the `ssh` service, so an
// entry can limit ssh to some networks without a second, wider rule beside it. `from` is not tied to the zone's networks: the rule sits on the
// zone's interface, and the anti-spoof chain already drops a source that does not belong there (R-FW-17).
func (r *run) checkLocalPorts(fw dict) {
	v := get(fw, "local_ports")
	if v == nil {
		return
	}
	l, ok := v.([]any)
	if !ok {
		r.err("firewall.local_ports", "must be a list of {proto, port, from, zones, comment}")
		return
	}
	known := r.knownZones()
	ssh := zonesWithSSH(r.cfg, fw, r.allLans)
	seen := map[string]bool{}
	for i, xv := range l {
		p := fmt.Sprintf("firewall.local_ports[%d]", i)
		x, ok := xv.(dict)
		if !ok {
			r.err(p, "must be a mapping")
			continue
		}
		r.unknown(p, x, []string{"proto", "port", "from", "zones", "comment"})
		protoOK := isStr(get(x, "proto"), "tcp", "udp")
		if !protoOK {
			r.err(p+".proto", "must be tcp or udp")
		}
		lo, hi, portOK := ForwardPorts(get(x, "port"))
		if !portOK {
			r.err(p+".port", "must be an integer 1-65535 or a range 'low-high'")
		}
		var zones []string
		if has(x, "zones") {
			zl, ok := get(x, "zones").([]any)
			if !ok || len(zl) == 0 {
				r.err(p+".zones", "must be a non-empty list of LAN zone names (omit it for every zone)")
			}
			for _, z := range zl {
				if !isStr(z, known...) {
					r.err(p+".zones", "'"+pystr(z)+"' is not a LAN zone (zones: "+strings.Join(known, ", ")+")")
				} else {
					zones = append(zones, pystr(z))
				}
			}
		}
		var from []string
		if has(x, "from") {
			fl, ok := get(x, "from").([]any)
			if !ok || len(fl) == 0 {
				r.err(p+".from", "must be a non-empty list of IPv4 networks (omit it for every source on the interface)")
			}
			for _, f := range fl {
				ps, e := ParseNet4Range(f, true)
				if e != "" {
					r.err(p+".from", e)
				}
				for _, pf := range ps {
					from = append(from, pf.String())
				}
			}
		}
		if has(x, "comment") {
			if _, ok := get(x, "comment").(string); !ok {
				r.err(p+".comment", "must be a string")
			}
		}
		if !protoOK || !portOK {
			continue
		}
		end := hi
		if end == 0 {
			end = lo
		}
		pr := pystr(get(x, "proto"))
		for _, o := range ownedPorts {
			if o.proto == pr && o.port >= lo && o.port <= end {
				r.err(p+".port", pr+"/"+strconv.FormatInt(o.port, 10)+" is served by dmzd itself: use the '"+o.why+"' service in lan_to_local / to_local")
			}
		}
		if pr == "tcp" && lo <= 22 && end >= 22 {
			targets := zones
			if len(targets) == 0 {
				targets = known
			}
			for _, z := range targets {
				if ssh[z] {
					r.err(p+".port", "tcp/22 is served by the 'ssh' service of zone "+z+": take ssh out of its to_local to limit it with local_ports")
					break
				}
			}
		}
		sort.Strings(zones)
		sort.Strings(from)
		zones, from = slices.Compact(zones), slices.Compact(from)
		key := fmt.Sprintf("%s %d-%d %s %s", pr, lo, hi, strings.Join(zones, ","), strings.Join(from, ","))
		if seen[key] {
			r.err(p, "duplicate of an earlier entry")
		}
		seen[key] = true
	}
}
