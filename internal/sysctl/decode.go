// SPDX-License-Identifier: GPL-2.0-only

package sysctl

import (
	"fmt"
	"math/big"
	"sort"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

var (
	sectionKeys = []string{"tuning", "interfaces", "dangerous", "silence"}
	ipv6Keys    = []string{"disable", "accept_ra", "forwarding", "addr_gen_mode"}
)

func inList(l []string, k any) bool {
	s, ok := k.(string)
	if !ok {
		return false
	}
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func keyText(k any) string {
	if s, ok := k.(string); ok {
		return s
	}
	return fmt.Sprint(k)
}

// scalar normalises a decoded scalar for the maps of the section: big integers become int64 when they fit.
func scalar(v any) any {
	if b, ok := v.(*big.Int); ok && b.IsInt64() {
		return b.Int64()
	}
	return v
}

// Decode turns the loaded `sysctl` value of a v2 document into a Section. It reports the structural errors (a wrong type, an unknown key of the section) as
// "path: text" lines (Q-CFG-4); value ranges and key names are Validate's business.
func Decode(v any) (Section, []string) {
	var s Section
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	m, ok := v.(*config.Map)
	if !ok {
		return s, []string{"sysctl: must be a mapping"}
	}
	for _, k := range m.Keys() {
		if !inList(sectionKeys, k) {
			err("sysctl."+keyText(k), "unknown key")
		}
	}
	scalars := func(name string) map[string]any {
		x, has := m.Get(name)
		if !has || x == nil {
			return nil
		}
		d, ok := x.(*config.Map)
		if !ok {
			err("sysctl."+name, "must be a mapping of sysctl key to value")
			return nil
		}
		out := map[string]any{}
		for _, k := range d.Keys() {
			val, _ := d.Get(k)
			switch val.(type) {
			case *config.Map, []any, nil:
				err("sysctl."+name+"."+keyText(k), "must be a number, a boolean or a string")
				continue
			}
			out[keyText(k)] = scalar(val)
		}
		return out
	}
	s.Tuning = scalars("tuning")
	s.Dangerous = scalars("dangerous")
	if x, has := m.Get("silence"); has && x != nil {
		l, ok := x.([]any)
		if !ok {
			err("sysctl.silence", "must be a list of sysctl keys")
		}
		for i, e := range l {
			if str, ok := e.(string); ok {
				s.Silence = append(s.Silence, str)
			} else {
				err(fmt.Sprintf("sysctl.silence[%d]", i), "must be a sysctl key")
			}
		}
	}
	if x, has := m.Get("interfaces"); has && x != nil {
		d, ok := x.(*config.Map)
		if !ok {
			err("sysctl.interfaces", "must be a mapping of interface name to settings")
		} else {
			s.Interfaces = map[string]InterfaceSection{}
			for _, k := range d.Keys() {
				name := keyText(k)
				path := "sysctl.interfaces." + name
				iv, _ := d.Get(k)
				im, ok := iv.(*config.Map)
				if !ok {
					err(path, "must be a mapping")
					continue
				}
				var is InterfaceSection
				for _, ik := range im.Keys() {
					if keyText(ik) != "ipv6" {
						err(path+"."+keyText(ik), "unknown key")
					}
				}
				if pv, has := im.Get("ipv6"); has && pv != nil {
					is.IPv6 = decodeIPv6(path+".ipv6", pv, err)
				}
				s.Interfaces[name] = is
			}
		}
	}
	sort.Strings(errs)
	return s, errs
}

func decodeIPv6(path string, v any, err func(path, text string)) *IPv6 {
	m, ok := v.(*config.Map)
	if !ok {
		err(path, "must be a mapping")
		return nil
	}
	out := &IPv6{}
	for _, k := range m.Keys() {
		name := keyText(k)
		val, _ := m.Get(k)
		val = scalar(val)
		if !inList(ipv6Keys, k) {
			err(path+"."+name, "unknown key")
			continue
		}
		switch x := val.(type) {
		case bool:
			if name != "disable" {
				err(path+"."+name, "must be an integer")
				continue
			}
			out.Disable = &x
		case int64:
			if name == "disable" {
				if x != 0 && x != 1 {
					err(path+".disable", "must be true or false")
					continue
				}
				b := x == 1
				out.Disable = &b
				continue
			}
			n := x
			switch name {
			case "accept_ra":
				out.AcceptRA = &n
			case "forwarding":
				out.Forwarding = &n
			case "addr_gen_mode":
				out.AddrGenMode = &n
			}
		default:
			err(path+"."+name, "must be an integer")
		}
	}
	return out
}
