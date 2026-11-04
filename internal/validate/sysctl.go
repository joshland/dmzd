// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/sysctl"
)

// The `sysctl` section (schema v2; Q-CFG-4, docs/design/sysctl-schema.md): tuning, interfaces, dangerous and silence, validated against the catalogue in
// package sysctl.

// interfaceNames are the names a sysctl.interfaces entry may use: the declared links, the WAN, every LAN zone and link, and the HA interface.
func interfaceNames(cfg dict) map[string]bool {
	names := map[string]bool{}
	add := func(v any) {
		if s, ok := v.(string); ok && s != "" {
			names[s] = true
		}
	}
	if l, ok := get(cfg, "links").([]any); ok {
		for _, x := range l {
			if d, ok := x.(dict); ok {
				add(get(d, "name"))
			}
		}
	}
	physical := func(d dict, def string) {
		add(def)
		add(get(d, "name"))
		add(get(d, "link"))
	}
	if w, ok := get(cfg, "wan").(dict); ok {
		physical(w, "wan0")
	} else {
		add("wan0")
	}
	var lans []any
	if l, ok := get(cfg, "lan").([]any); ok {
		lans = l
	} else if get(cfg, "lan") != nil {
		lans = []any{get(cfg, "lan")}
	}
	for _, x := range lans {
		if d, ok := x.(dict); ok {
			add(get(d, "name"))
			add(get(d, "link"))
		}
	}
	if len(lans) == 0 {
		add("lan0")
	}
	if h, ok := get(cfg, "ha").(dict); ok {
		if hi, ok := get(h, "interface").(dict); ok {
			physical(hi, "ha0")
		}
	}
	return names
}

// Sysctl decodes and validates the `sysctl` section of a document. The section is nil when absent. errs are validation errors in the usual "path: text" form;
// the result carries the warnings and the critical alerts for the plan and doctor (they do not block the apply).
func Sysctl(cfg dict) (sec *sysctl.Section, res sysctl.Result, errs []string) {
	v, has := cfg.Get("sysctl")
	if !has {
		return nil, res, nil
	}
	if n, _ := get(cfg, "schema_version").(int64); n != 2 {
		return nil, res, []string{"sysctl: needs schema_version: 2"}
	}
	s, derrs := sysctl.Decode(v)
	if len(derrs) > 0 {
		return nil, res, derrs
	}
	names := interfaceNames(cfg)
	res = sysctl.Validate(s, func(n string) bool { return names[n] })
	for _, f := range res.Errors {
		errs = append(errs, f.Message)
	}
	return &s, res, errs
}

func checkSysctl(cfg dict) []string {
	_, _, errs := Sysctl(cfg)
	return errs
}
