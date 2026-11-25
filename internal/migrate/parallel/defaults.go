// SPDX-License-Identifier: GPL-2.0-only

package parallel

import (
	"bytes"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Defaults is R-MIG-16: the converted export's gateway.yml set up beside the box in service. own gives the address of each zone (by network)
// and of a static WAN ("wan"); a place without an entry, or with an empty one, keeps the export's address (a duplicate, said in a note). Every
// zone gets DHCP off (the range and reservations stay for the cutover), the export's CARP addresses are left out of ha.vip, the HE tunnel is
// off; BGP neighbours and port forwards stay, with a note each, and a neighbour's default_originate is left out (report-60). The text keeps its comments and order. notes says what changed and what is
// left to the admin.
func Defaults(text string, own map[string]string) (out string, notes []string, err error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return "", nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return "", nil, fmt.Errorf("the document is not a mapping of sections")
	}
	root := doc.Content[0]
	tree, err := config.Parse([]byte(text))
	if err != nil {
		return "", nil, err
	}

	var zones []*yaml.Node
	switch l := child(root, "lan"); {
	case l == nil:
	case l.Kind == yaml.SequenceNode:
		zones = l.Content
	case l.Kind == yaml.MappingNode:
		zones = []*yaml.Node{l}
	}
	for _, z := range zones {
		a := child(z, "address")
		if a == nil {
			continue
		}
		n, ok := Network(a.Value)
		if !ok {
			continue
		}
		name := scalar(z, "name")
		if name == "" {
			name = scalar(z, "link")
		}
		if v := own[n.String()]; v != "" && v != a.Value {
			notes = append(notes, fmt.Sprintf("zone %s: own address %s (the *Sense box keeps %s)", name, v, a.Value))
			a.Value = v
		} else {
			notes = append(notes, fmt.Sprintf("zone %s: keeps the *Sense address %s: a duplicate while the box is in service", name, a.Value))
		}
		if d := child(z, "dhcp"); d != nil && d.Kind == yaml.MappingNode {
			if e := child(d, "enabled"); e == nil || e.Value != "false" {
				set(d, "enabled", "false", "!!bool")
				notes = append(notes, fmt.Sprintf("zone %s: DHCP off until the cutover (the range and reservations stay)", name))
			}
		}
	}

	if w := child(root, "wan"); w != nil {
		if a := child(w, "address"); a != nil && IsAddr(Host(a.Value)) {
			if v := own["wan"]; v != "" && v != a.Value {
				notes = append(notes, fmt.Sprintf("wan: own address %s (the *Sense box keeps %s); check that it is free on the WAN", v, a.Value))
				moved := 0 // a SNAT or port forward written for the export's WAN address follows the node's
				for _, sec := range []string{"snat", "port_forwards"} {
					if l := child(child(root, "firewall"), sec); l != nil && l.Kind == yaml.SequenceNode {
						for _, r := range l.Content {
							if ip := child(r, "wan_ip"); ip != nil && ip.Value == Host(a.Value) {
								ip.Value = Host(v)
								moved++
							}
						}
					}
				}
				if moved > 0 {
					notes = append(notes, fmt.Sprintf("firewall: %d SNAT or port-forward rules on the *Sense WAN address %s moved to %s", moved, Host(a.Value), Host(v)))
				}
				a.Value = v
			} else {
				notes = append(notes, fmt.Sprintf("wan: keeps the *Sense address %s: a duplicate while the box is in service; no free address was found in its network: "+
					"give the node its own WAN address or uplink before it runs beside the box", a.Value))
			}
		}
		if t := child(child(w, "ipv6"), "tunnel"); t != nil && t.Kind == yaml.MappingNode {
			set(t, "enabled", "false", "!!bool")
			notes = append(notes, "wan.ipv6.tunnel: off until the cutover (wan.ipv6.tunnel.enabled: false): the tunnel update would take IPv6 from the box in service")
		}
	}

	if h := child(root, "ha"); h != nil && child(h, "vip") != nil {
		del(h, "vip")
		notes = append(notes, "ha.vip: left out, the CARP addresses belong to the box in service; give the pair its own shared addresses before it validates")
	}

	for _, n := range List(tree, "routing", "bgp", "neighbors") {
		notes = append(notes, fmt.Sprintf("bgp neighbor %s: kept; the peer must also accept this node's address, and announcing the same prefixes from two routers is a choice", Str(Get(n, "address"))))
	}
	// report-60: a node beside the box in service that announces 0.0.0.0/0 to the same peers competes with the box for their default traffic
	if l := child(child(child(root, "routing"), "bgp"), "neighbors"); l != nil && l.Kind == yaml.SequenceNode {
		for _, n := range l.Content {
			if d := child(n, "default_originate"); d != nil && d.Value == "true" {
				del(n, "default_originate")
				addr := ""
				if a := child(n, "address"); a != nil {
					addr = a.Value
				}
				notes = append(notes, fmt.Sprintf("bgp neighbor %s: default_originate off until the cutover (the box in service announces the default route; "+
					"set `default_originate: true` again when this node takes over)", addr))
			}
		}
	}
	if fw := List(tree, "firewall", "port_forwards"); len(fw) > 0 {
		wan := Str(Get(tree, "wan", "address"))
		if v := own["wan"]; v != "" {
			wan = v
		}
		notes = append(notes, fmt.Sprintf("port forwards (%d): on this node's own WAN address (%s), not the *Sense box's", len(fw), Host(wan)))
	}

	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return "", nil, err
	}
	if err := enc.Close(); err != nil {
		return "", nil, err
	}
	return b.String(), notes, nil
}

func child(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func scalar(m *yaml.Node, key string) string {
	if c := child(m, key); c != nil && c.Kind == yaml.ScalarNode {
		return strings.TrimSpace(c.Value)
	}
	return ""
}

// set puts key: value first in a mapping, or replaces the value where the key is.
func set(m *yaml.Node, key, value, tag string) {
	if c := child(m, key); c != nil {
		c.Kind, c.Tag, c.Value, c.Style = yaml.ScalarNode, tag, value, 0
		return
	}
	k := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	v := &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value}
	m.Content = append([]*yaml.Node{k, v}, m.Content...)
}

func del(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return
		}
	}
}
