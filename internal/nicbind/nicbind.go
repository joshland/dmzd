// SPDX-License-Identifier: GPL-2.0-only

// Package nicbind is where a configuration binds an interface to a NIC (the `match` of each slot, R-CLI-104), and the resolution of a device
// name placeholder (`match: {name: ens18}`) to that NIC's MAC on the node (R-CLI-104, Q-WEB-13 1A, report-137).
package nicbind

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Slot is one place that binds an interface to a NIC: a mapping that holds (or held) `match`.
type Slot struct {
	Name string
	M    *config.Map
}

// NIC is a physical interface of this box: its current name and its MAC (lower-case colon form).
type NIC struct{ Name, MAC string }

func asMap(v any) *config.Map { m, _ := v.(*config.Map); return m }

func get(m *config.Map, k string) any {
	if m == nil {
		return nil
	}
	v, _ := m.Get(k)
	return v
}

func str(v any) string { s, _ := v.(string); return s }

func nameOr(m *config.Map, def string) string {
	if n := str(get(m, "name")); n != "" {
		return n
	}
	return def
}

// Slots are the WAN, each LAN zone, the HA interface, each uplink and plain interface, each ethernet link and each bond or bridge member that is not on a link: every mapping a NIC
// is bound to by `match`.
func Slots(doc *config.Map) []Slot {
	var out []Slot
	add := func(name string, m *config.Map) {
		if m != nil && get(m, "link") == nil {
			out = append(out, Slot{name, m})
		}
	}
	if w := asMap(get(doc, "wan")); w != nil {
		add(nameOr(w, "wan"), w)
	}
	switch l := get(doc, "lan").(type) {
	case *config.Map:
		add(nameOr(l, "lan"), l)
	case []any:
		for i, e := range l {
			add(nameOr(asMap(e), "lan"+strconv.Itoa(i)), asMap(e))
		}
	}
	add(nameOr(asMap(get(asMap(get(doc, "ha")), "interface")), "ha"), asMap(get(asMap(get(doc, "ha")), "interface")))
	for _, sec := range []string{"uplinks", "interfaces"} { // R-MWAN-1, R-NET-17: each binds a NIC by match too
		l, _ := get(doc, sec).([]any)
		for i, e := range l {
			add(nameOr(asMap(e), sec+strconv.Itoa(i)), asMap(e))
		}
	}
	links, _ := get(doc, "links").([]any)
	for i, e := range links {
		lk := asMap(e)
		name := nameOr(lk, "link"+strconv.Itoa(i))
		if str(get(lk, "kind")) == "ethernet" {
			add(name, lk)
		}
		members, _ := get(lk, "members").([]any)
		for j, me := range members {
			add(name+"#"+strconv.Itoa(j+1), asMap(me))
		}
	}
	return out
}

// Placeholder is the device name a slot's `match` names without a MAC, or "".
func Placeholder(s Slot) string {
	m := asMap(get(s.M, "match"))
	if m == nil || get(m, "mac") != nil {
		return ""
	}
	return str(get(m, "name"))
}

// Resolve replaces every device name placeholder with the MAC of the NIC of that name on this box (Q-WEB-13 1A): `match: {name: ens18}` becomes
// `match: {mac: ...}`, so no `OriginalName=` is rendered for it (report-137). It returns one line per slot it bound. A name that is no NIC of this
// box, or one NIC named by two slots (or by a slot and a MAC binding), refuses and leaves doc unchanged.
func Resolve(doc *config.Map, nics []NIC) ([]string, error) {
	byName := map[string]NIC{}
	for _, n := range nics {
		byName[n.Name] = n
	}
	taken := map[string]string{} // MAC -> slot, the bindings by MAC already in the document
	for _, s := range Slots(doc) {
		if m := asMap(get(s.M, "match")); m != nil {
			if mac := strings.ToLower(str(get(m, "mac"))); mac != "" {
				taken[mac] = s.Name
			}
		}
	}
	type bind struct {
		s Slot
		n NIC
	}
	var todo []bind
	for _, s := range Slots(doc) {
		name := Placeholder(s)
		if name == "" {
			continue
		}
		n, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("%s: there is no NIC %q on this box (%s)", s.Name, name, names(nics))
		}
		if other := taken[n.MAC]; other != "" {
			return nil, fmt.Errorf("%s: the NIC %s is already bound to %s", s.Name, name, other)
		}
		taken[n.MAC] = s.Name
		todo = append(todo, bind{s, n})
	}
	var out []string
	for _, b := range todo {
		mm := config.NewMap()
		mm.Set("mac", b.n.MAC)
		b.s.M.Set("match", mm)
		out = append(out, fmt.Sprintf("%s: %s (%s)", b.s.Name, b.n.Name, b.n.MAC))
	}
	return out, nil
}

func names(nics []NIC) string {
	var n []string
	for _, x := range nics {
		n = append(n, x.Name)
	}
	if len(n) == 0 {
		return "no NIC found"
	}
	sort.Strings(n)
	return "NICs: " + strings.Join(n, ", ")
}
