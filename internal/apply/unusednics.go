// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// UnusedNICPrefix starts the file of a NIC the configuration does not name (R-NET-13, Q-NET-7). "05" sorts it before any catch-all .network file
// (the Arch installer's 20-ethernet.network), so that file never matches the NIC and systemd-networkd-wait-online does not wait for it.
const UnusedNICPrefix = "/etc/systemd/network/05-dmz-unused-"

// unusedGlob is every such file: the engine owns them, so a NIC that the configuration starts to name, or that is gone, loses its file.
const unusedGlob = UnusedNICPrefix + "*.network"

// ipAddrLink is one entry of `ip -j -d addr show`: the fields R-NET-13 reads.
type ipAddrLink struct {
	Ifname   string `json:"ifname"`
	LinkType string `json:"link_type"`
	Address  string `json:"address"`
	Master   string `json:"master"`
	Linkinfo *struct {
		Kind string `json:"info_kind"`
	} `json:"linkinfo"`
	AddrInfo []struct {
		Local string `json:"local"`
		Scope string `json:"scope"`
	} `json:"addr_info"`
}

// UnusedNICFile is the whole file for one NIC (Q-NET-7 option A): networkd leaves the NIC unmanaged, as it is (down, no address, nothing sent), and the online
// wait ignores it. Unmanaged, not only RequiredForOnline=no: a managed link is brought up, and a NIC that is up can no longer be renamed to a zone added
// later without dmz_rename_links (R-APPLY-21; KVM bed V14, 2.0.22).
func UnusedNICFile(nic string) string {
	return "# dmzd (R-NET-13, Q-NET-7): " + nic + " is not in the configuration. This file comes before any catch-all .network file:\n" +
		"# networkd leaves the NIC as it is, and systemd-networkd-wait-online does not wait for it at boot. Name it in gateway.yml to use it.\n" +
		"[Match]\nName=" + nic + "\n\n[Link]\nUnmanaged=yes\nRequiredForOnline=no\n"
}

// ClassifyNICs reads `ip -j -d addr show` against the configuration's links (R-NET-13). unused are the physical ethernet NICs the configuration does not
// name and that hold no global address: the apply gives each the RequiredForOnline=no file. outside are the ones it does not name that hold a global
// address: something else configures them, so dmzd leaves them alone, reports a non-fatal error at the apply and raises AL-NET-8. A NIC the configuration
// names (by name, match name, or the MAC of a link not renamed yet), a virtual link's parent, a bond or bridge member and every virtual link are neither.
func ClassifyNICs(ipJSON string, x Extras) (unused []string, outside map[string][]string, err error) {
	outside = map[string][]string{}
	if strings.TrimSpace(ipJSON) == "" {
		return nil, outside, nil
	}
	var links []ipAddrLink
	if err := json.Unmarshal([]byte(ipJSON), &links); err != nil {
		return nil, nil, err
	}
	named := map[string]bool{}
	macs := map[string]bool{}
	for _, l := range x.Links {
		named[l.Name] = true
		if l.MatchName != "" {
			named[l.MatchName] = true
		}
		if l.Mac != "" {
			macs[strings.ToLower(l.Mac)] = true
		}
	}
	for _, v := range x.VirtualLinks {
		named[v.Name] = true
		if v.Parent != "" {
			named[v.Parent] = true
		}
	}
	for _, l := range links {
		if l.Ifname == "" || l.Ifname == "lo" || l.LinkType != "ether" || l.Linkinfo != nil || l.Master != "" {
			continue // not a physical ethernet NIC, or a member of another device
		}
		if named[l.Ifname] || macs[strings.ToLower(l.Address)] {
			continue
		}
		var global []string
		for _, a := range l.AddrInfo {
			if a.Scope == "global" {
				global = append(global, a.Local)
			}
		}
		if len(global) > 0 {
			outside[l.Ifname] = global
			continue
		}
		unused = append(unused, l.Ifname)
	}
	sort.Strings(unused)
	return unused, outside, nil
}

// OutsideNICError is the non-fatal error of the apply for a NIC outside dmzd's control (R-NET-13; owner, 2026-11-27: "Interfaces outside of dmzd's control
// should produce non-fatal errors and a persistent alert").
func OutsideNICError(nic string, addrs []string) string {
	return "ERROR (non-fatal): " + nic + " is not in the configuration but holds " + strings.Join(addrs, ", ") +
		": it is outside dmzd's control (something else configures it), so dmzd leaves it alone. Name it in gateway.yml, or remove its other configuration (AL-NET-8)"
}

// unusedNICs is R-NET-13 in the apply: before the stale files are computed it adds to the plan the file of every unused NIC (ClassifyNICs) and reports
// each NIC outside dmzd's control as a non-fatal error. It reports whether it ran, so the stale step owns the files only then (a --tags run without
// network keeps them).
func (e *Engine) unusedNICs(ctx context.Context) bool {
	if !e.services() || !e.selected("network") || e.in.Plan == nil {
		return false
	}
	r := e.run(ctx, "ip", "-j", "-d", "addr", "show")
	if !r.OK() {
		e.say("unused NICs: ip addr show failed (%s): no NIC is marked as unused this time", strings.TrimSpace(r.Stderr))
		return false
	}
	unused, outside, err := ClassifyNICs(r.Stdout, e.in.Extras)
	if err != nil {
		e.say("unused NICs: cannot read ip addr show (%v): no NIC is marked as unused this time", err)
		return false
	}
	names := make([]string, 0, len(outside))
	for n := range outside {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		e.say("%s", OutsideNICError(n, outside[n]))
		e.report.NonFatal = append(e.report.NonFatal, OutsideNICError(n, outside[n]))
		e.fact("nic-outside:"+n, strings.Join(outside[n], ","))
	}
	if len(unused) > 0 { // the caller's plan stays as it was: the Manager plans and then applies the same input
		np := *e.in.Plan
		np.Files = append([]*plan.File(nil), e.in.Plan.Files...)
		e.in.Plan = &np
	}
	for _, n := range unused {
		e.in.Plan.AddFile(UnusedNICPrefix+n+".network", UnusedNICFile(n), plan.Component("network"), plan.Mode(0o644), plan.Notify("reload networkd"))
	}
	e.fact("nic-unused", fmt.Sprint(unused))
	return true
}
