// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"net/http"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// R-WEB-70: on the device the Zones box binds each zone (and the WAN) to one of this machine's NICs, a pick from the list with name, MAC and link. The
// binding is the zone's `match: {mac: ...}`. A zone on a `link` (a VLAN, a bond) is bound through that link and is not offered. On the workstation there is
// no binding: the zones are bound on the device when the document is imported there.

// zoneBind is one zone of the draft as the binding table shows it.
type zoneBind struct {
	Key  string // "wan", "lan" (one mapping) or "lan/<i>" (a list entry): the form field is nic.<Key>
	Name string
	MAC  string // the bound MAC, "" when unbound
	Link string // the zone is on this link instead (not offered)
}

// zoneEntries walks the draft's wan and lan entries, calling fn with each entry's key and mapping node.
func zoneEntries(root *yaml.Node, fn func(key string, n *yaml.Node)) {
	if _, w := mapGet(root, "wan"); w != nil && w.Kind == yaml.MappingNode {
		fn("wan", w)
	}
	_, l := mapGet(root, "lan")
	switch {
	case l == nil:
	case l.Kind == yaml.MappingNode:
		fn("lan", l)
	case l.Kind == yaml.SequenceNode:
		for i, e := range l.Content {
			if e.Kind == yaml.MappingNode {
				fn("lan/"+strconv.Itoa(i), e)
			}
		}
	}
}

func scalarAt(n *yaml.Node, keys ...string) string {
	for _, k := range keys {
		if n == nil || n.Kind != yaml.MappingNode {
			return ""
		}
		_, n = mapGet(n, k)
	}
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

// zoneBindings lists the zones of a draft for the binding table.
func zoneBindings(text string) []zoneBind {
	doc, err := parseTree(text)
	if err != nil {
		return nil
	}
	var out []zoneBind
	zoneEntries(doc.Content[0], func(key string, n *yaml.Node) {
		b := zoneBind{Key: key, Name: scalarAt(n, "name"), MAC: strings.ToLower(scalarAt(n, "match", "mac")), Link: scalarAt(n, "link")}
		if b.Name == "" {
			b.Name = key
		}
		out = append(out, b)
	})
	return out
}

// bindZones sets match: {mac: M} on each zone named in pick (key -> MAC); an empty MAC leaves the zone as it is. A zone on a link is never changed.
func bindZones(text string, pick map[string]string) (string, error) {
	doc, err := parseTree(text)
	if err != nil {
		return "", err
	}
	zoneEntries(doc.Content[0], func(key string, n *yaml.Node) {
		mac := strings.ToLower(strings.TrimSpace(pick[key]))
		if mac == "" || scalarAt(n, "link") != "" {
			return
		}
		m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Style: yaml.FlowStyle, Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "mac"}, {Kind: yaml.ScalarNode, Tag: "!!str", Value: mac, Style: yaml.DoubleQuotedStyle}}}
		if i, _ := mapGet(n, "match"); i >= 0 {
			n.Content[i+1] = m
			return
		}
		n.Content = append([]*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: "match"}, m}, n.Content...)
	})
	return yamlText(doc)
}

// postZoneNICs is POST /feature/zones/nics: bind the zones to the chosen NICs in the session's draft (the device only).
func (s *Server) postZoneNICs(w http.ResponseWriter, r *http.Request) {
	if s.opt.Workstation {
		s.refuse(w, http.StatusConflict, "On the workstation a zone has no NIC.", "Nothing was changed. The zones are bound on the device, when the document is imported there.", "/feature/zones", "Back to Zones")
		return
	}
	if !s.readForm(w, r, "/feature/zones", "Back to Zones") {
		return
	}
	known := map[string]bool{}
	for _, n := range s.nicsNow() {
		known[n.MAC] = true
	}
	pick := map[string]string{}
	for k, v := range r.PostForm {
		if key, ok := strings.CutPrefix(k, "nic."); ok && len(v) > 0 && v[0] != "" {
			if !known[strings.ToLower(v[0])] {
				s.refuse(w, http.StatusBadRequest, "That NIC is not on this machine.", "Nothing was changed. Choose from the list.", "/feature/zones", "Back to Zones")
				return
			}
			pick[key] = v[0]
		}
	}
	next, err := bindZones(s.draftText(), pick)
	if err != nil {
		s.refuse(w, http.StatusBadRequest, "The draft could not be read ("+err.Error()+").", "Nothing was changed.", "/feature/zones", "Back to Zones")
		return
	}
	s.mu.Lock()
	if strings.TrimSpace(s.edit.YAML) != "" {
		s.edit.YAML = next
	} else {
		s.device = next
	}
	s.mu.Unlock()
	s.opt.Activity.Event("feature-nics", "zones", strconv.Itoa(len(pick)))
	http.Redirect(w, r, "/feature/zones?saved=1", http.StatusSeeOther)
}

// R-WEB-70, Q-WEB-13 1A: on the workstation the Zones box takes a device name for the WAN, each zone and the HA interface, the name the node gives that
// NIC (ens18). The draft carries it as `match: {name: ...}`; on the node `dmzctl config import` and the takeover bind each name to that NIC's MAC
// (R-CLI-104). The suggestion is the connected node's NIC names in order (R-WEB-58), else ens18, ens19, ...

// devBind is one slot of the workstation's device table.
type devBind struct {
	Key     string // "wan", "lan", "lan/<i>" or "ha": the form field is dev.<Key>
	Name    string
	Device  string // the device name the draft holds, "" when none
	MAC     string // the slot is bound by MAC already (not offered)
	Link    string // the slot is on this link instead (not offered)
	Suggest string
}

// devEntries walks the slots the device table offers: the zones of zoneEntries, then the HA interface.
func devEntries(root *yaml.Node, fn func(key string, n *yaml.Node)) {
	zoneEntries(root, fn)
	if _, ha := mapGet(root, "ha"); ha != nil && ha.Kind == yaml.MappingNode {
		if _, i := mapGet(ha, "interface"); i != nil && i.Kind == yaml.MappingNode {
			fn("ha", i)
		}
	}
}

// devSuggestions are the names offered for the device table: the connected node's NICs, else ens18 onward, at least n of them.
func devSuggestions(probed []string, n int) []string {
	out := append([]string(nil), probed...)
	for i := 0; len(out) < n; i++ {
		name := "ens" + strconv.Itoa(18+i)
		dup := false
		for _, p := range out {
			dup = dup || p == name
		}
		if !dup {
			out = append(out, name)
		}
	}
	return out
}

// deviceBindings lists the slots of a draft for the workstation's device table, each with its suggestion (a name no other slot holds yet).
func deviceBindings(text string, probed []string) ([]devBind, []string) {
	doc, err := parseTree(text)
	if err != nil {
		return nil, nil
	}
	var out []devBind
	devEntries(doc.Content[0], func(key string, n *yaml.Node) {
		b := devBind{Key: key, Name: scalarAt(n, "name"), Device: scalarAt(n, "match", "name"), MAC: strings.ToLower(scalarAt(n, "match", "mac")), Link: scalarAt(n, "link")}
		if b.Name == "" {
			b.Name = key
		}
		out = append(out, b)
	})
	names := devSuggestions(probed, len(out))
	held := map[string]bool{}
	for _, b := range out {
		held[b.Device] = true
	}
	next := 0
	for i := range out {
		if out[i].Device != "" || out[i].MAC != "" || out[i].Link != "" {
			continue
		}
		for next < len(names) && held[names[next]] {
			next++
		}
		if next < len(names) {
			out[i].Suggest = names[next]
			held[names[next]] = true
		}
	}
	return out, names
}

// devName is a Linux interface name: 1 to 15 characters, no slash, no space, not "." or "..".
func devName(s string) bool {
	if s == "" || len(s) > 15 || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' || r == '@') {
			return false
		}
	}
	return true
}

// setDevices sets match: {name: D} on each slot named in pick (key -> device); an empty name leaves the slot as it is. A slot on a link, or bound by
// MAC, is never changed.
func setDevices(text string, pick map[string]string) (string, error) {
	doc, err := parseTree(text)
	if err != nil {
		return "", err
	}
	devEntries(doc.Content[0], func(key string, n *yaml.Node) {
		dev := strings.TrimSpace(pick[key])
		if dev == "" || scalarAt(n, "link") != "" || scalarAt(n, "match", "mac") != "" {
			return
		}
		m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Style: yaml.FlowStyle, Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "name"}, {Kind: yaml.ScalarNode, Tag: "!!str", Value: dev}}}
		if i, _ := mapGet(n, "match"); i >= 0 {
			n.Content[i+1] = m
			return
		}
		n.Content = append([]*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: "match"}, m}, n.Content...)
	})
	return yamlText(doc)
}

// postZoneDevices is POST /feature/zones/devices: the device name of each slot in the session's draft (the workstation only).
func (s *Server) postZoneDevices(w http.ResponseWriter, r *http.Request) {
	if !s.opt.Workstation {
		s.refuse(w, http.StatusConflict, "On the device a zone is bound to a NIC of this machine.", "Nothing was changed. Choose the NIC from the list.", "/feature/zones", "Back to Zones")
		return
	}
	if !s.readForm(w, r, "/feature/zones", "Back to Zones") {
		return
	}
	pick, seen := map[string]string{}, map[string]string{}
	for k, v := range r.PostForm {
		key, ok := strings.CutPrefix(k, "dev.")
		if !ok || len(v) == 0 || strings.TrimSpace(v[0]) == "" {
			continue
		}
		dev := strings.TrimSpace(v[0])
		if !devName(dev) {
			s.refuse(w, http.StatusBadRequest, "“"+dev+"” is not a device name.", "Nothing was changed. A device name is what `ip -br link` shows on the node, such as ens18.", "/feature/zones", "Back to Zones")
			return
		}
		if other, dup := seen[dev]; dup {
			s.refuse(w, http.StatusBadRequest, dev+" is given to two zones ("+other+" and "+key+").", "Nothing was changed. Each zone needs its own device.", "/feature/zones", "Back to Zones")
			return
		}
		seen[dev], pick[key] = key, dev
	}
	next, err := setDevices(s.draftText(), pick)
	if err != nil {
		s.refuse(w, http.StatusBadRequest, "The draft could not be read ("+err.Error()+").", "Nothing was changed.", "/feature/zones", "Back to Zones")
		return
	}
	s.mu.Lock()
	if strings.TrimSpace(s.edit.YAML) != "" {
		s.edit.YAML = next
	} else {
		s.device = next
	}
	s.mu.Unlock()
	s.opt.Activity.Event("feature-devices", "zones", strconv.Itoa(len(pick)))
	http.Redirect(w, r, "/feature/zones?saved=1", http.StatusSeeOther)
}
