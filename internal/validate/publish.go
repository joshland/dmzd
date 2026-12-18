// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// publishName is a DNS name of two labels or more, or `*.` and such a name (R-FW-47). It goes into the proxy's configuration as it is, so nothing else may pass.
var publishName = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// checkPublish validates firewall.publish (R-FW-47, R-VAL-459): one entry per WAN address, the TLS ports it listens on and the host names it serves.
func (r *run) checkPublish(fw dict) {
	if !has(fw, "publish") {
		return
	}
	l, ok := get(fw, "publish").([]any)
	if !ok {
		r.err("firewall.publish", "must be a list of {wan_ip, ports, hosts}")
		return
	}
	if !schemaV2(r.cfg) {
		r.err("firewall.publish", "needs schema_version: 2")
	}
	if r.haOn && len(l) > 0 && getd(r.ha, "mode", "") != SplitMode { // R-FW-50: the peer's own LAN address is a firewall address too, and only ha.peer_lan names it (a split pair has none: its LAN addresses are the slices')
		if !truthy(get(r.ha, "peer_lan")) {
			r.err("ha.peer_lan", "required with firewall.publish on an HA pair: the peer's own LAN address, which a published server may not be")
		} else if !r.haShared && !truthy(get(r.lanDNS, "advertise_peer")) {
			r.checkPeerLan() // else checked with the shared WAN or with advertise_peer
		}
	}
	seenIP := map[netip.Addr]bool{}
	for i, ev := range l {
		p := fmt.Sprintf("firewall.publish[%d]", i)
		e, ok := ev.(dict)
		if !ok {
			r.err(p, "must be a mapping")
			continue
		}
		r.unknown(p, e, []string{"wan_ip", "ports", "hosts"})
		wip, wipOK := chk(r, p+".wan_ip", parseIP4(getd(e, "wan_ip", "")))
		if wipOK {
			r.checkWANIP(p+".wan_ip", wip)
			if seenIP[wip] {
				r.err(p+".wan_ip", wip.String()+" is in an earlier entry: one entry per address")
			}
			seenIP[wip] = true
		}
		ports := []int64{443}
		if has(e, "ports") {
			ports = nil
			pl, ok := get(e, "ports").([]any)
			if !ok || len(pl) == 0 {
				r.err(p+".ports", "must be a non-empty list of ports (omit it for 443)")
			}
			seen := map[int64]bool{}
			for _, v := range pl {
				n, isInt := v.(int64)
				switch {
				case !isInt || n < 1 || n > 65535:
					r.err(p+".ports", "must be integers 1-65535")
				case n == 22 || n == 80:
					r.err(p+".ports", fmt.Sprintf("%d is not a TLS port (port 80 opens by itself for a host with acme_port)", n))
				case seen[n]:
					r.err(p+".ports", fmt.Sprintf("%d is there twice", n))
				default:
					ports = append(ports, n)
				}
				seen[n] = true
			}
		}
		acme := r.checkPublishHosts(p, e)
		if acme {
			ports = append(ports, 80)
		}
		if wipOK {
			r.publishForwardClash(p, fw, wip, ports)
		}
	}
}

// checkPublishHosts checks the hosts of one entry and reports whether one of them has an acme_port.
func (r *run) checkPublishHosts(p string, e dict) (acme bool) {
	hl, ok := get(e, "hosts").([]any)
	if !ok || len(hl) == 0 {
		r.err(p+".hosts", "must be a non-empty list of {name, to, to_port, acme_port, proxy_protocol}")
		return false
	}
	own := r.firewallAddrs()
	for _, n := range r.lanNets { // a network's own and broadcast address are no server's
		own[n.Masked().Addr()], own[lastAddr(n)] = true, true
	}
	seen := map[string]bool{}
	for j, hv := range hl {
		hp := fmt.Sprintf("%s.hosts[%d]", p, j)
		h, ok := hv.(dict)
		if !ok {
			r.err(hp, "must be a mapping")
			continue
		}
		r.unknown(hp, h, []string{"name", "to", "to_port", "acme_port", "proxy_protocol"})
		name, isS := get(h, "name").(string)
		low := strings.ToLower(name)
		switch {
		case !isS || len(name) > 253 || !publishName.MatchString(low):
			r.err(hp+".name", "must be a DNS name (app.example.org) or a wildcard (*.example.org)")
		case seen[low]:
			r.err(hp+".name", "'"+low+"' is there twice on this address")
		}
		seen[low] = true
		if to, ok := chk(r, hp+".to", parseIP4(getd(h, "to", ""))); ok && r.lanAddr != nil {
			in := false
			for _, n := range append(append([]netip.Prefix{}, r.lanNets...), behindNets(r.cfg)...) { // as a port forward's `to` (R-VAL-374)
				in = in || inNet(n, to)
			}
			switch {
			case !in:
				r.err(hp+".to", fmt.Sprintf("%s is outside the LAN %s", to, r.lanAddr.net))
			case own[to]: // R-FW-50
				r.err(hp+".to", to.String()+" is an address of the firewall: publish a server behind it")
			}
		}
		for _, k := range []string{"to_port", "acme_port"} {
			if has(h, k) && !intIn(get(h, k), 1, 65535) {
				r.err(hp+"."+k, "must be an integer 1-65535")
			}
		}
		acme = acme || has(h, "acme_port")
		if has(h, "proxy_protocol") && !isBool(get(h, "proxy_protocol")) {
			r.err(hp+".proxy_protocol", "must be true or false")
		}
	}
	return acme
}

// publishForwardClash refuses a tcp port forward that would take a published port's traffic: destination NAT comes before the proxy's socket.
func (r *run) publishForwardClash(p string, fw dict, wip netip.Addr, ports []int64) {
	fl, _ := get(fw, "port_forwards").([]any)
	for i, fv := range fl {
		f, ok := fv.(dict)
		if !ok || !isStr(get(f, "proto"), "tcp") {
			continue
		}
		if s, isS := get(f, "wan_ip").(string); isS {
			if a, err := netip.ParseAddr(s); err != nil || a != wip {
				continue
			}
		}
		lo, hi, ok := ForwardPorts(get(f, "port"))
		if !ok {
			continue
		}
		for _, n := range ports {
			if lo <= n && n <= max(lo, hi) {
				r.err(p, fmt.Sprintf("tcp/%d on %s is already forwarded by firewall.port_forwards[%d]", n, wip, i))
			}
		}
	}
}
