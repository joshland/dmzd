// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Shared zone keys of the HA pair (Q-HA-11). Each lan[] entry (a zone, named by `name`) has keys that are shared in meaning and must be equal on both
// nodes, and keys that are the node's own (match, name, address, secondary, ipv6.address, link, mode), which never travel and are never compared.

// ZoneKeys are the shared keys of a lan[] entry; "ipv6.ra" is the ra key inside ipv6.
var ZoneKeys = []string{"dhcp", "domain", "dns", "to_local", "to_wan", "ipv6.ra"}

// ZoneSet is the shared keys of each zone: zone name -> key -> YAML text.
type ZoneSet map[string]map[string]string

// ZoneDiff is one difference between two nodes. Key is empty when the whole zone is on one side only (a zone is reported, never created). A and B are the
// YAML texts of the key ("" when absent on that side); for a missing zone they are "absent" or "present".
type ZoneDiff struct {
	Zone string `json:"zone"`
	Key  string `json:"key,omitempty"`
	A    string `json:"a"`
	B    string `json:"b"`
}

func (d ZoneDiff) String() string {
	if d.Key == "" {
		return fmt.Sprintf("zone %s: %s here, %s on the peer", d.Zone, d.A, d.B)
	}
	return fmt.Sprintf("zone %s, %s: here %s, peer %s", d.Zone, d.Key, oneLine(d.A), oneLine(d.B))
}

func oneLine(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(absent)"
	}
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " ")), " ")
}

// lanMaps returns the lan[] mapping nodes by zone name (a lan given as one mapping is one zone).
func lanMaps(doc *yaml.Node) map[string]*yaml.Node {
	out := map[string]*yaml.Node{}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return out
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "lan" {
			continue
		}
		v := root.Content[i+1]
		var items []*yaml.Node
		switch v.Kind {
		case yaml.MappingNode:
			items = []*yaml.Node{v}
		case yaml.SequenceNode:
			items = v.Content
		}
		for n, it := range items {
			if it.Kind != yaml.MappingNode {
				continue
			}
			name := fmt.Sprintf("lan[%d]", n)
			if x := mapGet(it, "name"); x != nil {
				name = x.Value
			}
			out[name] = it
		}
	}
	return out
}

func mapGet(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func mapDel(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return
		}
	}
}

func mapSet(m *yaml.Node, key string, v *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = v
			return
		}
	}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, v)
}

func nodeText(n *yaml.Node) (string, error) {
	var b strings.Builder
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(n); err != nil {
		return "", err
	}
	_ = enc.Close()
	return b.String(), nil
}

// ZonesOf reads the shared zone keys of a document.
func ZonesOf(doc []byte) (ZoneSet, error) {
	var d yaml.Node
	if err := yaml.Unmarshal(doc, &d); err != nil {
		return nil, err
	}
	zs := ZoneSet{}
	for name, l := range lanMaps(&d) {
		keys := map[string]string{}
		for _, k := range ZoneKeys {
			var n *yaml.Node
			if k == "ipv6.ra" {
				if v6 := mapGet(l, "ipv6"); v6 != nil && v6.Kind == yaml.MappingNode {
					n = mapGet(v6, "ra")
				}
			} else {
				n = mapGet(l, k)
			}
			if n == nil {
				continue
			}
			t, err := nodeText(n)
			if err != nil {
				return nil, err
			}
			keys[k] = t
		}
		zs[name] = keys
	}
	return zs, nil
}

func sameYAML(a, b string) bool {
	if a == b {
		return true
	}
	if a == "" || b == "" {
		return false
	}
	va, ea := config.Parse([]byte(a))
	vb, eb := config.Parse([]byte(b))
	return ea == nil && eb == nil && canonical(va) == canonical(vb)
}

// CompareZoneSets lists the differences in the shared keys, zones matched by name, sorted by zone and key (Q-HA-11). a is this node, b the peer.
func CompareZoneSets(a, b ZoneSet) []ZoneDiff {
	names := map[string]bool{}
	for n := range a {
		names[n] = true
	}
	for n := range b {
		names[n] = true
	}
	var sorted []string
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	var out []ZoneDiff
	for _, n := range sorted {
		za, oka := a[n]
		zb, okb := b[n]
		switch {
		case oka && !okb:
			out = append(out, ZoneDiff{Zone: n, A: "present", B: "absent"})
			continue
		case !oka && okb:
			out = append(out, ZoneDiff{Zone: n, A: "absent", B: "present"})
			continue
		}
		for _, k := range ZoneKeys {
			if !sameYAML(za[k], zb[k]) {
				out = append(out, ZoneDiff{Zone: n, Key: k, A: za[k], B: zb[k]})
			}
		}
	}
	return out
}

// CompareZones compares the shared zone keys of two documents (Q-HA-11). Node-own keys (address, match, name, secondary, ipv6.address, link) never differ
// here. The sync, `dmzctl doctor` and `dmzctl validate --peer` all use it.
func CompareZones(a, b []byte) ([]ZoneDiff, error) {
	za, err := ZonesOf(a)
	if err != nil {
		return nil, err
	}
	zb, err := ZonesOf(b)
	if err != nil {
		return nil, err
	}
	return CompareZoneSets(za, zb), nil
}

// applyZones sets the shared keys of the local zones from zs; a zone only in zs is skipped (reported by the diff, never created), a key absent in zs is
// removed locally.
func applyZones(doc []byte, zs ZoneSet) ([]byte, error) {
	if len(zs) == 0 {
		return doc, nil
	}
	var d yaml.Node
	if err := yaml.Unmarshal(doc, &d); err != nil {
		return nil, err
	}
	for name, l := range lanMaps(&d) {
		keys, ok := zs[name]
		if !ok {
			continue
		}
		for _, k := range ZoneKeys {
			text, have := keys[k]
			var v yaml.Node
			if have {
				if err := yaml.Unmarshal([]byte(text), &v); err != nil || len(v.Content) != 1 {
					return nil, fmt.Errorf("zone %s, %s: not one YAML value", name, k)
				}
			}
			if k == "ipv6.ra" {
				v6 := mapGet(l, "ipv6")
				if !have {
					if v6 != nil && v6.Kind == yaml.MappingNode {
						mapDel(v6, "ra")
					}
					continue
				}
				if v6 == nil || v6.Kind != yaml.MappingNode {
					v6 = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
					mapSet(l, "ipv6", v6)
				}
				mapSet(v6, "ra", v.Content[0])
				continue
			}
			if have {
				mapSet(l, k, v.Content[0])
			} else {
				mapDel(l, k)
			}
		}
	}
	t, err := nodeText(&d)
	return []byte(t), err
}
