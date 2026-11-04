// SPDX-License-Identifier: GPL-2.0-only

package sysctl

import (
	"reflect"
	"testing"
)

func TestReport_QCFG4_Lines(t *testing.T) {
	s := &Section{Dangerous: map[string]any{"net.ipv4.ip_forward": 0, "vm.swappiness": 10}}
	alerts := []Finding{
		{Path: "sysctl.dangerous", Key: "net.ipv4.ip_forward", Message: "sysctl.dangerous: net.ipv4.ip_forward alters a core feature (R-X)", Requirement: "R-X", Severity: SevCritical},
		{Path: "sysctl.dangerous", Key: "vm.swappiness", Message: "sysctl.dangerous: vm.swappiness overrides the managed kernel settings", Requirement: "Q-CFG-4", Severity: SevWarning},
	}
	tests := []struct {
		name       string
		warn, alrt []Finding
		want       []string
	}{
		{"none", nil, nil, nil},
		{"warning only", []Finding{{Message: "m", Severity: SevWarning}}, nil, []string{"warning: m"}},
		{"alerts", nil, alerts, []string{
			"CRITICAL: " + alerts[0].Message,
			"warning: " + alerts[1].Message,
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Lines(tc.warn, tc.alrt); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %q want %q", got, tc.want)
			}
		})
	}
	act := ActiveDangerous(s, alerts)
	want := []string{"sysctl dangerous (critical): net.ipv4.ip_forward = 0", "sysctl dangerous (warning): vm.swappiness = 10"}
	if got := PlanLines(act); !reflect.DeepEqual(got, want) {
		t.Errorf("plan lines %q", got)
	}
	if ActiveDangerous(nil, alerts) != nil {
		t.Error("nil section must give nothing")
	}
}
