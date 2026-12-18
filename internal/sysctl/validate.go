// SPDX-License-Identifier: GPL-2.0-only

package sysctl

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Severity of a finding.
const (
	SevError    = "error"
	SevCritical = "critical"
	SevWarning  = "warning"
)

// Finding is one validation error or alert.
type Finding struct {
	Path        string // e.g. sysctl.tuning, sysctl.interfaces.ha0.ipv6
	Key         string
	Message     string
	Requirement string
	Severity    string
}

// Result of Validate: Errors block the apply, Alerts do not (Q-CFG-4 rule 3).
type Result struct {
	Errors []Finding
	Alerts []Finding
	// Warnings are the silenceable TunableWarn warnings (Severity "warning"); they do not block the apply.
	Warnings []Finding
}

// toInt converts a decoded YAML/JSON scalar to an integer; bool is accepted for 0/1 keys by the caller.
func toInt(v any) (int64, bool, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true, false
	case int64:
		return x, true, false
	case uint64:
		if x > 1<<62 {
			return 0, false, false
		}
		return int64(x), true, false
	case float64:
		if x == float64(int64(x)) {
			return int64(x), true, false
		}
	case bool:
		if x {
			return 1, true, true
		}
		return 0, true, true
	}
	return 0, false, false
}

// checkValue returns an error message when v does not fit the entry, else "".
func checkValue(e Entry, v any) string {
	n, ok, wasBool := toInt(v)
	if !ok || (wasBool && e.Type != Bool01) {
		return "must be an integer"
	}
	switch e.Type {
	case Bool01:
		if n != 0 && n != 1 {
			return "must be 0 or 1"
		}
	case Enum:
		for _, a := range e.Allowed {
			if a == n {
				return ""
			}
		}
		return fmt.Sprintf("must be one of %v", e.Allowed)
	default:
		if n < e.Min || n > e.Max {
			return fmt.Sprintf("must be an integer %d-%d", e.Min, e.Max)
		}
	}
	return ""
}

// Validate checks the section. known tells whether an interface name exists (nil accepts any).
func Validate(s Section, known func(ifname string) bool) Result {
	var r Result
	silenced := map[string]bool{}
	for _, k := range s.Silence {
		silenced[k] = true
	}
	add := func(f Finding) {
		if f.Severity == SevError {
			r.Errors = append(r.Errors, f)
		} else {
			r.Alerts = append(r.Alerts, f)
		}
	}
	for k, v := range s.Tuning {
		path := "sysctl.tuning"
		e, ifn, ok := Lookup(k)
		switch {
		case !ok:
			add(Finding{path, k, fmt.Sprintf("sysctl: %s is not tunable; put it under sysctl.dangerous", k), "Q-CFG-4", SevError})
		case ifn != "" || e.IfField != "":
			add(Finding{path, k, fmt.Sprintf("sysctl: %s is a per-interface key; set it under sysctl.interfaces", k), "Q-CFG-4", SevError})
		case e.Group == Critical:
			add(Finding{path, k, fmt.Sprintf("sysctl: %s is fixed by %s and cannot be tuned; use sysctl.dangerous to override it", k, e.Requirement), e.Requirement, SevError})
		default:
			if m := checkValue(e, v); m != "" {
				add(Finding{path, k, fmt.Sprintf("sysctl: %s %s", k, m), e.Requirement, SevError})
			} else if e.Group == TunableWarn && !silenced[k] {
				msg := fmt.Sprintf("sysctl: %s is set away from its default (%s); list it under sysctl.silence to switch this warning off", k, e.Description)
				if strings.Contains(e.Description, "monitor.detail") {
					msg = fmt.Sprintf("sysctl: %s is set away from its default; monitor.detail overrides the value where it applies; list it under sysctl.silence to switch this warning off", k)
				}
				r.Warnings = append(r.Warnings, Finding{path, k, msg, e.Requirement, SevWarning})
			}
		}
	}
	for _, k := range s.Silence {
		e, _, ok := Lookup(k)
		_, dang := s.Dangerous[k]
		switch {
		case !ok:
			add(Finding{"sysctl.silence", k, fmt.Sprintf("sysctl.silence: %s is not in the catalogue", k), "Q-CFG-4", SevError})
		case dang || e.Group != TunableWarn || e.Core || e.PerInterface():
			add(Finding{"sysctl.silence", k, fmt.Sprintf("sysctl.silence: %s: this warning cannot be silenced", k), "Q-CFG-4", SevError})
		}
	}
	for name, is := range s.Interfaces {
		path := "sysctl.interfaces." + name
		if known != nil && !known(name) {
			add(Finding{path, name, fmt.Sprintf("sysctl: unknown interface %q", name), "Q-CFG-4", SevError})
		}
		if is.IPv6 == nil {
			continue
		}
		for _, e := range Catalogue {
			if e.IfField == "" {
				continue
			}
			n, ok := is.IPv6.field(e.IfField)
			if !ok {
				continue
			}
			if m := checkValue(e, n); m != "" {
				add(Finding{path + ".ipv6", e.IfField, fmt.Sprintf("sysctl: %s %s", e.Concrete(name), m), e.Requirement, SevError})
			}
		}
	}
	for k, v := range s.Dangerous {
		if m := dangerousRefused(k, v); m != "" { // R-SEC-60
			add(Finding{"sysctl.dangerous", k, "sysctl.dangerous: " + m, "R-SEC-60", SevError})
			continue
		}
		e, _, ok := Lookup(k)
		if ok && (e.Group == Critical || e.Core) {
			add(Finding{"sysctl.dangerous", k, fmt.Sprintf("sysctl.dangerous: %s alters a core feature (%s)", k, e.Requirement), e.Requirement, SevCritical})
		} else {
			add(Finding{"sysctl.dangerous", k, fmt.Sprintf("sysctl.dangerous: %s overrides the managed kernel settings", k), "Q-CFG-4", SevWarning})
		}
	}
	sortFindings(r.Errors)
	sortFindings(r.Alerts)
	sortFindings(r.Warnings)
	return r
}

func sortFindings(f []Finding) {
	sort.Slice(f, func(i, j int) bool {
		if f[i].Path != f[j].Path {
			return f[i].Path < f[j].Path
		}
		return f[i].Key < f[j].Key
	})
}

// Setting is one effective kernel value.
type Setting struct {
	Key    string
	Value  any
	Source string // "admin", "default", "feature" (a config-dependent override) or "dangerous"
}

// Effective lists every catalogue key with the admin's value or the default (Q-CFG-4 rule 5), then the dangerous keys,
// which win by coming last. overrides carries the config-dependent values a feature fixes (rp_filter 2 with bird,
// nf_conntrack_tcp_loose 1 with HA, disable_ipv6 1 without IPv6): they replace the catalogue default, and beat an admin value
// only on a critical key (a tunable key keeps the admin's value). Per-interface entries exist only for interfaces named in the section. The section is assumed valid.
func Effective(s Section, overrides map[string]any) []Setting {
	var out []Setting
	for _, e := range Catalogue {
		if e.PerInterface() {
			continue
		}
		ov, hasOv := overrides[e.Key]
		if v, ok := s.Tuning[e.Key]; ok && !(hasOv && e.Group == Critical) {
			n, _, _ := toInt(v)
			out = append(out, Setting{e.Key, n, "admin"})
		} else if hasOv {
			out = append(out, Setting{e.Key, ov, "feature"})
		} else {
			out = append(out, Setting{e.Key, e.Default, "default"})
		}
	}
	names := make([]string, 0, len(s.Interfaces))
	for n := range s.Interfaces {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, e := range Catalogue {
			if e.IfField == "" {
				continue
			}
			if v, ok := s.Interfaces[n].IPv6.field(e.IfField); ok {
				out = append(out, Setting{e.Concrete(n), v, "admin"})
			} else if !s.Partial[n] {
				out = append(out, Setting{e.Concrete(n), e.Default, "default"})
			}
		}
	}
	dk := make([]string, 0, len(s.Dangerous))
	for k := range s.Dangerous {
		dk = append(dk, k)
	}
	sort.Strings(dk)
	for _, k := range dk {
		out = append(out, Setting{k, s.Dangerous[k], "dangerous"})
	}
	return out
}

// keyIsTemplateOf reports whether a concrete key belongs to the catalogue (exact or template).
func keyInCatalogue(k string) bool {
	_, _, ok := Lookup(strings.TrimPrefix(k, "-"))
	return ok
}

// R-SEC-60: what sysctl.dangerous may hold. It is written as `-key = value` to a sysctl.d file. A key names one setting (no glob, no `=`, no space); a text
// value is numbers and words; and the kernel settings that make the kernel run a program or write a file as root are never set from the document.
var (
	dangerousKey   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,127}$`)
	dangerousValue = regexp.MustCompile(`^[A-Za-z0-9_.,:+-]+( [A-Za-z0-9_.,:+-]+)*$`)
	// runsAProgram are the settings whose value the kernel runs or writes to as root (a crash or a module request is enough).
	runsAProgram = map[string]bool{"kernel.core_pattern": true, "kernel.modprobe": true, "kernel.hotplug": true, "kernel.poweroff_cmd": true,
		"kernel.usermodehelper.bset": true, "kernel.usermodehelper.inheritable": true}
)

func dangerousRefused(k string, v any) string {
	key := strings.ReplaceAll(strings.TrimPrefix(k, "-"), "/", ".")
	switch {
	case !dangerousKey.MatchString(strings.TrimPrefix(k, "-")):
		return "a key is one kernel setting: letters, digits and _ . : / - (no glob, no space)"
	case runsAProgram[key]:
		return key + " makes the kernel run a program or write a file as root: dmzd never sets it"
	}
	if t, ok := v.(string); ok && (len(t) > 256 || !dangerousValue.MatchString(t)) {
		return k + ": a text value is numbers and words (letters, digits and _ . , : + -, separated by single spaces)"
	}
	return ""
}
