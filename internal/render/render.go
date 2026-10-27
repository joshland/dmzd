// SPDX-License-Identifier: GPL-2.0-only

// Package render turns the model into the plan: one renderer per component of the formula, appended in the order of R-APPLY-7.
// Output is produced from the typed model, never by editing a previous output.
package render

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// A Renderer appends the files, services and packages of one area to the plan.
type Renderer struct {
	Name       string
	Components []string // the plan components this renderer is the only source of; used to report golden progress per component
	Render     func(m *model.Model, p *plan.Plan)
}

// Renderers are the implemented renderers in the order of R-APPLY-7: sysctl, network, tunnel6, firewall, kea, dnsdist, knot, keepalived,
// sharedwan, radvd, conntrackd, bird, vpn. A renderer is added here by its task (T5.x).
var Renderers []Renderer

// AllComponents are the plan components of R-APPLY-5.
var AllComponents = []string{"hold", "system", "network", "firewall", "dhcp", "dns", "bird", "vpn", "ha"}

// Implemented is the set of components that dmzd produces completely.
func Implemented() map[string]bool {
	out := map[string]bool{}
	for _, r := range Renderers {
		for _, c := range r.Components {
			out[c] = true
		}
	}
	return out
}

// Render builds the plan for a model.
func Render(m *model.Model) *plan.Plan {
	p := &plan.Plan{}
	for _, r := range Renderers {
		r.Render(m, p)
	}
	return p
}
