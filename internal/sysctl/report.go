// SPDX-License-Identifier: GPL-2.0-only

package sysctl

import "fmt"

// Active is one dangerous key in effect, for the plan, doctor, status and alert surfaces (Q-CFG-4 rule 3).
type Active struct {
	Key      string `json:"key"`
	Value    any    `json:"value"`
	Severity string `json:"severity"` // critical (a core feature) or warning
}

// ActiveDangerous lists the dangerous keys of s with their values, in the order of alerts (which Validate sorts). alerts are the findings
// Validate returned in Result.Alerts; a nil section gives nil.
func ActiveDangerous(s *Section, alerts []Finding) []Active {
	if s == nil {
		return nil
	}
	var out []Active
	for _, f := range alerts {
		if f.Path != "sysctl.dangerous" {
			continue
		}
		out = append(out, Active{Key: f.Key, Value: s.Dangerous[f.Key], Severity: f.Severity})
	}
	return out
}

// Lines are the report lines for the findings of a valid document, for `dmzctl validate` and the plan: each silenceable warning, then each
// alert, critical ones marked. A document without a sysctl section gives none (Q-CFG-4: v1 output is unchanged).
func Lines(warnings, alerts []Finding) []string {
	var out []string
	for _, f := range warnings {
		out = append(out, "warning: "+f.Message)
	}
	for _, f := range alerts {
		if f.Severity == SevCritical {
			out = append(out, "CRITICAL: "+f.Message)
		} else {
			out = append(out, "warning: "+f.Message)
		}
	}
	return out
}

// PlanLines is one summary line per dangerous key, naming the key and value, for the plan.
func PlanLines(act []Active) []string {
	var out []string
	for _, a := range act {
		out = append(out, fmt.Sprintf("sysctl dangerous (%s): %s = %v", a.Severity, a.Key, a.Value))
	}
	return out
}
