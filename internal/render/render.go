// SPDX-License-Identifier: GPL-2.0-only

// Package render turns the model into the plan: one renderer per area of the formula, appended in the order of R-APPLY-7.
// Output is produced from the typed model, never by editing a previous output.
//
// A renderer lives in its own file and registers itself in an init function:
//
//	func init() { Register("sysctl", renderSysctl) }
//
// The registry keeps R-APPLY-7's order whatever the order of registration, and reports which plan components are complete.
package render

import (
	"fmt"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// Func appends the files, services, packages and owned globs of one area to the plan.
type Func func(m *model.Model, p *plan.Plan)

// order is the renderer order of R-APPLY-7 and, for each renderer, the plan components it contributes files or services to.
// A component is complete when every renderer that contributes to it is registered.
var order = []struct {
	name       string
	components []string
}{
	{"sysctl", []string{"network"}},
	{"hostname", []string{"network"}},
	{"network", []string{"network"}},
	{"tunnel6", []string{"network"}},
	{"ddns", []string{"network"}},
	{"shaping", []string{"network"}},
	{"admin", []string{"network"}},
	{"firewall", []string{"hold", "firewall"}},
	{"publish", []string{"firewall"}},
	{"kea", []string{"dhcp"}},
	{"dnsdist", []string{"dns"}},
	{"knot", []string{"dns"}},
	{"leased", []string{"dns"}},
	{"time", []string{"time"}},
	{"keepalived", []string{"ha"}},
	{"sharedwan", []string{"ha"}},
	{"radvd", []string{"ha"}},
	{"conntrackd", []string{"ha"}},
	{"bird", []string{"bird"}},
	{"vpn", []string{"vpn"}},
	{"vector", []string{"logging"}},
}

// AllComponents are the plan components of R-APPLY-5 that renderers produce.
var AllComponents = []string{"hold", "network", "firewall", "dhcp", "dns", "time", "bird", "vpn", "ha", "logging"}

var registered = map[string]Func{}

// Register adds the renderer of the given name (one of the names in order). Registering a name twice or an unknown name panics.
func Register(name string, f Func) {
	known := false
	for _, o := range order {
		if o.name == name {
			known = true
		}
	}
	if !known {
		panic(fmt.Sprintf("render: unknown renderer %q", name))
	}
	if _, dup := registered[name]; dup {
		panic(fmt.Sprintf("render: renderer %q registered twice", name))
	}
	registered[name] = f
}

// Implemented is the set of plan components whose renderers are all registered.
func Implemented() map[string]bool {
	missing := map[string]bool{}
	seen := map[string]bool{}
	for _, o := range order {
		for _, c := range o.components {
			seen[c] = true
			if registered[o.name] == nil {
				missing[c] = true
			}
		}
	}
	out := map[string]bool{}
	for c := range seen {
		if !missing[c] {
			out[c] = true
		}
	}
	return out
}

// Names lists the registered renderers in order.
func Names() []string {
	var out []string
	for _, o := range order {
		if registered[o.name] != nil {
			out = append(out, o.name)
		}
	}
	return out
}

// Render builds the plan for a model.
func Render(m *model.Model) *plan.Plan {
	p := &plan.Plan{}
	for _, o := range order {
		if f := registered[o.name]; f != nil {
			f(m, p)
		}
	}
	return p
}
