// SPDX-License-Identifier: GPL-2.0-only

package model

import "net/netip"

// DoctorConf is the `doctor` section (schema v2; Q-NET-4, R-DOC-3). MTUTargets are the internet probe targets of `dmzctl doctor`; Set is true when
// `mtu_target` is in the document, so an empty list (probes off) differs from an absent key (the built-in defaults).
type DoctorConf struct {
	MTUTargets []netip.Addr `json:"mtu_target"`
	Set        bool         `json:"set"`
}

// DefaultMTUTargets are the built-in internet probe targets (Q-NET-4): Google and Cloudflare, both families. Quad9 (9.9.9.9) is a suggestion in the docs only.
var DefaultMTUTargets = []netip.Addr{
	netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1"),
	netip.MustParseAddr("2001:4860:4860::8888"), netip.MustParseAddr("2606:4700:4700::1111"),
}

// EffectiveMTUTargets is the list the doctor probes: the configured list (possibly empty), else the defaults.
func (m *Model) EffectiveMTUTargets() []netip.Addr {
	if m.Doctor != nil && m.Doctor.Set {
		return m.Doctor.MTUTargets
	}
	return DefaultMTUTargets
}

func resolveDoctor(cfg dict) *DoctorConf {
	d, ok := get(cfg, "doctor").(dict)
	if !ok {
		return nil
	}
	out := &DoctorConf{}
	if v, present := d.Get("mtu_target"); present {
		out.Set = true
		list, _ := v.([]any)
		for _, x := range list {
			out.MTUTargets = append(out.MTUTargets, must(netip.ParseAddr(str(x))))
		}
	}
	return out
}
