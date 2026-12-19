// SPDX-License-Identifier: GPL-2.0-only

// Package fwedit changes the firewall rules of a configuration document (Q-FW-21 A): what `dmzctl fw` and the API share.
package fwedit

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// refused are the presets that do not expand, with the reason (R-FW-58): the expanded rules must accept exactly what the preset accepted, and
// more than the firewall reads these.
var refused = map[string]string{
	"wan_to_local":  "its ssh is metered per source (R-SEC-15) and its icmp accepts four ICMP types, which a rule cannot say yet",
	"lan_to_wan":    "it matches the outgoing interface, which a rule cannot yet",
	"zones":         "a zone's to_wan matches the outgoing interface, which a rule cannot yet",
	"between_zones": "it matches the outgoing interface, which a rule cannot yet",
}

// kept are the lan_to_local services that stay in the list, with the reason.
var kept = map[string]string{
	"ssh":  "the lock-out guard and R-FW-38 read it",
	"api":  "the lock-out guard keeps it ahead of the rules (R-FW-56)",
	"dhcp": "Kea serves only the zones that list it (R-SEC-23)",
	"icmp": "the preset accepts four ICMP types; a rule cannot say which yet",
}

// Expand replaces the preset key by the rules it stands for, appended after the existing rules (R-FW-58): `local_ports` (every entry, or the
// entries that apply to zone) and the `dns` part of `lan_to_local` (every zone's, or zone's). It returns the summary line of the edit.
func Expand(cfg *config.Map, key, zone string) (string, error) {
	if why, ok := refused[key]; ok {
		return "", fmt.Errorf("%s does not expand: %s", key, why)
	}
	m, err := model.Resolve(config.Clone(cfg))
	if err != nil {
		return "", fmt.Errorf("the configuration does not resolve: %v", err)
	}
	var lans []*model.Lan
	for _, l := range m.Lans {
		if zone == "" || l.Zone == zone {
			lans = append(lans, l)
		}
	}
	if zone != "" && len(lans) == 0 {
		return "", fmt.Errorf("no LAN zone is named %s", zone)
	}
	fw := mapAt(cfg, "firewall")
	if fw == nil {
		fw = config.NewMap()
		cfg.Set("firewall", fw)
	}
	rules, _ := get(fw, "rules").([]any)
	ids := map[string]bool{}
	for _, r := range rules {
		if rm, ok := r.(*config.Map); ok {
			ids[fmt.Sprint(get(rm, "id"))] = true
		}
	}
	newID := func(base string) string {
		id := base
		for i := 2; ids[id]; i++ {
			id = fmt.Sprintf("%s-%d", base, i)
		}
		ids[id] = true
		return id
	}
	var added []any
	var notes []string
	switch key {
	case "local_ports":
		added, err = expandLocalPorts(fw, m, lans, zone, newID)
	case "lan_to_local":
		added, notes, err = expandLanToLocal(cfg, m, lans, newID)
	default:
		return "", fmt.Errorf("%s is no preset: give local_ports or lan_to_local (wan_to_local, lan_to_wan, zones and between_zones do not expand yet)", key)
	}
	if err != nil {
		return "", err
	}
	fw.Set("rules", append(rules, added...))
	s := fmt.Sprintf("%s: %d rule(s) appended after the existing rules", key, len(added))
	if len(notes) > 0 {
		s += "; kept in the preset: " + strings.Join(notes, "; ")
	}
	return s, nil
}

// expandLocalPorts turns each local_ports entry that applies to the zones into a pass rule to self on their interfaces; an entry that also
// applies to other zones keeps those.
func expandLocalPorts(fw *config.Map, m *model.Model, lans []*model.Lan, zone string, newID func(string) string) ([]any, error) {
	list, _ := get(fw, "local_ports").([]any)
	if len(list) == 0 {
		return nil, errors.New("firewall.local_ports is empty: nothing to expand")
	}
	var keep, out []any
	for i, x := range list {
		e, _ := x.(*config.Map)
		lp := m.Firewall.LocalPorts[i]
		var on, rest []string // interface names it applies to here, zone names it keeps
		for _, l := range m.Lans {
			if len(lp.Zones) > 0 && !slices.Contains(lp.Zones, l.Zone) {
				continue
			}
			if slices.Contains(lans, l) {
				on = append(on, l.Name)
			} else {
				rest = append(rest, l.Zone)
			}
		}
		if len(on) == 0 {
			keep = append(keep, x)
			continue
		}
		port := strconv.FormatInt(lp.Port, 10)
		if lp.PortHi > 0 {
			port += "-" + strconv.FormatInt(lp.PortHi, 10)
		}
		r := config.NewMap()
		r.Set("id", newID("lp-"+lp.Proto+"-"+strings.ReplaceAll(port, "-", "_")))
		r.Set("interface", oneOrList(on))
		r.Set("action", "pass")
		r.Set("proto", lp.Proto)
		if v, ok := e.Get("from"); ok {
			r.Set("from", v)
		}
		r.Set("to", "self")
		if lp.PortHi > 0 {
			r.Set("ports", port)
		} else {
			r.Set("ports", lp.Port)
		}
		c := "local_ports"
		if lp.Comment != "" {
			c += ": " + lp.Comment
		}
		r.Set("comment", c)
		out = append(out, r)
		if zone != "" && len(rest) > 0 { // the entry stays for its other zones
			n := config.Clone(e).(*config.Map)
			zs := make([]any, len(rest))
			for j, z := range rest {
				zs[j] = z
			}
			n.Set("zones", zs)
			keep = append(keep, n)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no local_ports entry applies to zone %s", zone)
	}
	if len(keep) == 0 {
		fw.Delete("local_ports")
	} else {
		fw.Set("local_ports", keep)
	}
	return out, nil
}

// expandLanToLocal turns the dns service of each zone's effective lan_to_local into a pass rule to self; the zone's to_local is written without it.
func expandLanToLocal(cfg *config.Map, m *model.Model, lans []*model.Lan, newID func(string) string) ([]any, []string, error) {
	entries := lanEntries(cfg)
	var out []any
	noteSet := map[string]bool{}
	for _, l := range lans {
		svc := m.Firewall.LanToLocal
		if l.ToLocal != nil {
			svc = l.ToLocal
		}
		if !slices.Contains(svc, "dns") {
			continue
		}
		i := slices.Index(m.Lans, l)
		if i >= len(entries) {
			return nil, nil, fmt.Errorf("zone %s: its lan entry is not in the document", l.Zone)
		}
		r := config.NewMap()
		r.Set("id", newID("dns-"+l.Zone))
		r.Set("interface", l.Name)
		r.Set("action", "pass")
		r.Set("proto", "tcp/udp")
		r.Set("to", "self")
		r.Set("ports", int64(53))
		r.Set("comment", "dns (lan_to_local)")
		out = append(out, r)
		var rest []any
		for _, s := range svc {
			if s == "dns" {
				continue
			}
			rest = append(rest, s)
			if why, ok := kept[s]; ok {
				noteSet[s+" ("+why+")"] = true
			}
		}
		if rest == nil {
			rest = []any{}
		}
		entries[i].Set("to_local", rest)
	}
	if len(out) == 0 {
		return nil, nil, errors.New("no zone accepts dns in its lan_to_local: nothing to expand (only dns expands: ssh, api, dhcp and icmp mean more than a rule)")
	}
	var notes []string
	for n := range noteSet {
		notes = append(notes, n)
	}
	slices.Sort(notes)
	return out, notes, nil
}

func lanEntries(cfg *config.Map) []*config.Map {
	switch v := get(cfg, "lan").(type) {
	case *config.Map:
		return []*config.Map{v}
	case []any:
		var out []*config.Map
		for _, x := range v {
			if e, ok := x.(*config.Map); ok {
				out = append(out, e)
			}
		}
		return out
	}
	return nil
}

func oneOrList(s []string) any {
	if len(s) == 1 {
		return s[0]
	}
	out := make([]any, len(s))
	for i, x := range s {
		out[i] = x
	}
	return out
}

func get(m *config.Map, k string) any {
	if m == nil {
		return nil
	}
	v, _ := m.Get(k)
	return v
}

func mapAt(m *config.Map, k string) *config.Map {
	v, _ := get(m, k).(*config.Map)
	return v
}
