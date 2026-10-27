// SPDX-License-Identifier: GPL-2.0-only

package testutil

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// The mutations of Mutations change what a config already has. Additions grows it: it appends entries to the lists the examples leave
// short (port forwards, SNAT pins, zone rules, pinholes, secondary addresses, reservations, DNS overrides, VPN peers and policies, forwarders),
// with values taken from the example's own networks. Many of the resulting configs are invalid and the callers skip them; the valid ones
// reach renderer branches no example does.

func str(v any) string { s, _ := v.(string); return s }

func mget(m any, k string) any {
	if d, ok := m.(*config.Map); ok {
		v, _ := d.Get(k)
		return v
	}
	return nil
}

func entry(kv ...any) *config.Map {
	m := config.NewMap()
	for i := 0; i+1 < len(kv); i += 2 {
		m.Set(kv[i], kv[i+1])
	}
	return m
}

// firstLan is the first LAN zone of a config (the mapping, or the first list entry).
func firstLan(root *config.Map) *config.Map {
	switch l := mget(root, "lan").(type) {
	case *config.Map:
		return l
	case []any:
		if len(l) > 0 {
			d, _ := l[0].(*config.Map)
			return d
		}
	}
	return nil
}

// hostIn returns the address at network+offset of an "a.b.c.d/len" interface text, or "".
func hostIn(iface string, offset int) string {
	p, err := netip.ParsePrefix(strings.TrimSpace(iface))
	if err != nil || !p.Addr().Is4() {
		return ""
	}
	a := p.Masked().Addr()
	for i := 0; i < offset; i++ {
		a = a.Next()
	}
	if !p.Contains(a) {
		return ""
	}
	return a.String()
}

// child returns root[key] as a mapping, creating it when absent or null.
func child(m *config.Map, key string) *config.Map {
	if d, ok := mget(m, key).(*config.Map); ok {
		return d
	}
	d := config.NewMap()
	m.Set(key, d)
	return d
}

// push appends v to the list m[key], creating the list when absent or null.
func push(m *config.Map, key string, v any) {
	l, _ := mget(m, key).([]any)
	m.Set(key, append(l, v))
}

func pubKey(i int) string {
	b := make([]byte, 32)
	for j := range b {
		b[j] = byte(i*7 + j)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// Additions lists copies of root with one list entry appended, each at several host offsets.
func Additions(root any, base string) []Case {
	r, ok := root.(*config.Map)
	if !ok {
		return nil
	}
	var cases []Case
	add := func(name string, edit func(m *config.Map)) {
		c := Clone(r).(*config.Map)
		edit(c)
		cases = append(cases, Case{fmt.Sprintf("%s/add/%s", base, name), c})
	}
	lan := firstLan(r)
	lanIf := str(mget(lan, "address"))
	wanIf := str(mget(mget(r, "wan"), "address"))
	for _, off := range []int{2, 20, 40, 240} {
		h := hostIn(lanIf, off)
		if h != "" {
			o := off
			add(fmt.Sprintf("forward-tcp/%d", o), func(m *config.Map) {
				push(child(m, "firewall"), "port_forwards", entry("proto", "tcp", "port", int64(8080), "to", h))
			})
			add(fmt.Sprintf("forward-udp-remap/%d", o), func(m *config.Map) {
				push(child(m, "firewall"), "port_forwards", entry("proto", "udp", "port", int64(5353), "to", h, "to_port", int64(53)))
			})
			add(fmt.Sprintf("forward-ssh/%d", o), func(m *config.Map) {
				push(child(m, "firewall"), "port_forwards", entry("proto", "tcp", "port", int64(22), "to", h))
			})
			add(fmt.Sprintf("forward-twice/%d", o), func(m *config.Map) {
				fw := child(m, "firewall")
				push(fw, "port_forwards", entry("proto", "tcp", "port", int64(8443), "to", h))
				push(fw, "port_forwards", entry("proto", "tcp", "port", int64(8443), "to", h))
			})
			add(fmt.Sprintf("reservation/%d", o), func(m *config.Map) {
				push(child(firstLanOf(m), "dhcp"), "reservations", entry("hostname", "zz-host", "mac", "02:00:00:aa:bb:01", "ip", h))
			})
			add(fmt.Sprintf("dns-host/%d", o), func(m *config.Map) {
				push(child(child(m, "dns"), "overrides"), "hosts", entry("name", "zz.example.org", "address", h))
			})
			add(fmt.Sprintf("snat/%d", o), func(m *config.Map) {
				if w := hostIn(wanIf, 0); w != "" {
					wi, _ := netip.ParsePrefix(wanIf)
					push(child(m, "firewall"), "snat", entry("from", h+"/32", "wan_ip", wi.Addr().String()))
				}
			})
			add(fmt.Sprintf("forward-wanip/%d", o), func(m *config.Map) {
				if wi, err := netip.ParsePrefix(wanIf); err == nil {
					push(child(m, "firewall"), "port_forwards", entry("proto", "tcp", "port", int64(8081), "to", h, "wan_ip", wi.Addr().String()))
				}
			})
		}
		if w := hostIn(wanIf, off); w != "" {
			p, _ := netip.ParsePrefix(wanIf)
			o := off
			add(fmt.Sprintf("wan-secondary/%d", o), func(m *config.Map) {
				push(child(m, "wan"), "secondary", w+"/"+fmt.Sprint(p.Bits()))
			})
			add(fmt.Sprintf("wan-secondary-forward/%d", o), func(m *config.Map) {
				push(child(m, "wan"), "secondary", w+"/"+fmt.Sprint(p.Bits()))
				if h := hostIn(lanIf, 3); h != "" {
					push(child(m, "firewall"), "port_forwards", entry("proto", "tcp", "port", int64(9000), "to", h, "wan_ip", w))
				}
			})
		}
	}
	add("lan-secondary", func(m *config.Map) { push(firstLanOf(m), "secondary", "10.250.0.1/24") })
	add("lan-secondary-two", func(m *config.Map) {
		push(firstLanOf(m), "secondary", "10.250.0.1/24")
		push(firstLanOf(m), "secondary", "10.250.1.1/24")
	})
	add("lan-forwarder", func(m *config.Map) { push(child(firstLanOf(m), "dns"), "forwarders", "9.9.9.9") })
	add("wan-dns", func(m *config.Map) { push(child(m, "wan"), "dns", "9.9.9.9") })
	add("dns-zone-block", func(m *config.Map) {
		push(child(child(m, "dns"), "overrides"), "zones", entry("zone", "blocked.example.org", "action", "nxdomain"))
	})
	add("dns-zone-forward", func(m *config.Map) {
		push(child(child(m, "dns"), "overrides"), "zones", entry("zone", "corp.example.org", "forward", []any{"9.9.9.9"}, "on_failure", "recurse"))
	})
	add("dns-zone-address", func(m *config.Map) {
		push(child(child(m, "dns"), "overrides"), "zones", entry("zone", "ads.example.org", "action", "address", "address", "0.0.0.0"))
	})
	add("dns-upstream-forward", func(m *config.Map) {
		up := child(child(m, "dns"), "upstream")
		up.Set("mode", "forward")
		up.Set("servers", []any{"9.9.9.9", "2620:fe::fe"})
	})
	add("dns-log", func(m *config.Map) { child(child(m, "dns"), "log").Set("retain", "72h") })
	add("lan-query-log", func(m *config.Map) {
		d := child(firstLanOf(m), "dns")
		d.Set("query_log", true)
		d.Set("query_log_retain", "48h")
	})
	add("lan-domain-leases", func(m *config.Map) {
		l := firstLanOf(m)
		l.Set("domain", "zz.example.org")
		child(l, "dns").Set("register_leases", true)
	})
	add("lan-dns-local", func(m *config.Map) { child(firstLanOf(m), "dns").Set("policy", "local") })

	// zone rules between the first two zones of a multi-LAN config
	if ls, ok := mget(r, "lan").([]any); ok && len(ls) > 1 {
		z := func(i int) string {
			e, _ := ls[i].(*config.Map)
			if _, link := e.Get("link"); link {
				return str(firstNonNil(mget(e, "name"), mget(e, "link")))
			}
			return str(firstNonNil(mget(e, "name"), "lan0"))
		}
		for _, act := range []string{"allow", "deny"} {
			a := act
			add("zone-"+a, func(m *config.Map) {
				push(child(m, "firewall"), "zones", entry("from", z(0), "to", z(1), "action", a))
				push(child(m, "firewall"), "zones", entry("from", z(1), "to", z(0), "action", a))
			})
		}
		add("zone-between-allow", func(m *config.Map) { child(m, "firewall").Set("between_zones", "allow") })
	}

	// IPv6 pinholes into the first zone's prefix
	if l6, ok := mget(lan, "ipv6").(*config.Map); ok {
		if p, err := netip.ParsePrefix(str(mget(l6, "prefix"))); err == nil {
			a := p.Masked().Addr()
			for i := 0; i < 10; i++ {
				a = a.Next()
			}
			add("pinhole-tcp", func(m *config.Map) {
				push(child(m, "firewall"), "inbound", entry("to", a.String(), "proto", "tcp", "ports", []any{int64(80), "8000-8010"}))
			})
			add("pinhole-udp-any", func(m *config.Map) {
				push(child(m, "firewall"), "inbound", entry("to", a.String(), "proto", "udp", "ports", []any{int64(53)}, "from", "any"))
			})
			add("pinhole-icmp", func(m *config.Map) {
				push(child(m, "firewall"), "inbound", entry("to", a.String(), "proto", "icmp"))
			})
		}
	}

	// VPN: a peer and policies on the first tunnel of the first namespace
	if vpn, ok := mget(r, "vpn").(*config.Map); ok && vpn.Len() > 0 {
		ns0 := vpn.Keys()[0]
		first := func(m *config.Map) *config.Map {
			v, _ := m.Get("vpn")
			nsv, _ := v.(*config.Map).Get(ns0)
			ts, _ := mget(nsv, "tunnels").([]any)
			if len(ts) == 0 {
				return nil
			}
			t, _ := ts[0].(*config.Map)
			return t
		}
		t0 := first(r)
		taddr := str(mget(t0, "address"))
		for _, off := range []int{3, 9, 50} {
			if h := hostIn(taddr, off); h != "" {
				o := off
				add(fmt.Sprintf("vpn-peer/%d", o), func(m *config.Map) {
					if t := first(m); t != nil {
						push(t, "peers", entry("name", "zzpeer", "ip", h, "public_key", pubKey(o)))
					}
				})
				add(fmt.Sprintf("vpn-peer-policy/%d", o), func(m *config.Map) {
					if t := first(m); t != nil {
						pol := entry("default", "deny", "rules", []any{
							entry("action", "permit", "to", "lan", "proto", "tcp", "ports", []any{int64(443), "8000-8100"}),
							entry("action", "permit", "to", "internet", "proto", "icmp"),
							entry("action", "deny", "to", "10.99.0.0/16")})
						push(t, "peers", entry("name", "zzpeer", "ip", h, "public_key", pubKey(o), "policy", pol))
					}
				})
			}
		}
		add("vpn-tunnel-policy-allow", func(m *config.Map) {
			if t := first(m); t != nil {
				t.Set("policy", entry("default", "allow", "internet_allow_private", true,
					"rules", []any{entry("action", "deny", "to", "lan", "proto", "udp", "ports", []any{int64(53)})},
					"inbound", entry("default", "allow", "rules", []any{entry("action", "permit", "from", "lan", "proto", "tcp")})))
			}
		})
		add("vpn-client-isolation-off", func(m *config.Map) {
			if t := first(m); t != nil {
				t.Set("client_isolation", false)
			}
		})
	}
	return cases
}

func firstLanOf(m *config.Map) *config.Map {
	if l := firstLan(m); l != nil {
		return l
	}
	return child(m, "lan")
}

func firstNonNil(vs ...any) any {
	for _, v := range vs {
		if v != nil {
			return v
		}
	}
	return nil
}
