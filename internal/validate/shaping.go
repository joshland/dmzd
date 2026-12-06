// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/shaping"
)

// The `wan.shaping` section (schema v2; F-1, Q-NET-5; R-VAL-440): CAKE on the WAN. down and up are both required when the section is present, a rate has a
// unit, and a schema 1 document that sets it is refused (the keys are v2 only; the reference schema is v1's).

// wanIfName is the WAN interface's name: wan.link, else wan.name, else wan0.
func wanIfName(cfg dict) string {
	w, _ := get(cfg, "wan").(dict)
	if w != nil && has(w, "link") {
		return pystr(get(w, "link"))
	}
	if s, ok := getd(w, "name", "wan0").(string); ok {
		return s
	}
	return "wan0"
}

// shapedInterface is the name of the device the shaper sits on: the WAN interface, or with a shared WAN the physical underlay (R-NET-12).
func shapedInterface(cfg dict) string {
	w, _ := get(cfg, "wan").(dict)
	if w == nil {
		return "wan0"
	}
	name := "wan0"
	if has(w, "link") {
		name = pystr(get(w, "link"))
	} else if s, ok := getd(w, "name", "wan0").(string); ok {
		name = s
	}
	if h, ok := get(cfg, "ha").(dict); ok {
		if sh, ok := get(h, "wan").(dict); ok && truthy(get(sh, "shared")) {
			if u, ok := get(sh, "underlay_name").(string); ok && u != "" {
				return u
			}
			return name + "p"
		}
	}
	return name
}

// Shaping decodes and validates `wan.shaping`; nil when the section is absent.
func Shaping(cfg dict) (*shaping.Config, []string) {
	w, _ := get(cfg, "wan").(dict)
	if w == nil || !has(w, "shaping") {
		return nil, nil
	}
	if n, _ := get(cfg, "schema_version").(int64); n != 2 {
		return nil, []string{"wan.shaping: needs schema_version: 2 (Q-NET-5)"}
	}
	c, errs := shaping.Decode(get(w, "shaping"))
	if len(errs) > 0 {
		return nil, errs
	}
	if ifn := shapedInterface(cfg); !shaping.NameOK(ifn) {
		return nil, []string{"wan.shaping: the ingress device " + shaping.IFBName(ifn) + " is longer than 15 characters; shorten the WAN interface name (Q-NET-5)"}
	}
	return c, nil
}

// R-CFG-50: wan.shaping (schema 2)
func checkShaping(cfg dict) []string {
	_, errs := Shaping(cfg)
	return errs
}
