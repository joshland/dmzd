// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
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
//
// owned holds the NICs (by name, or lower-case MAC) that one of dmzd's own networkd files matches now: such a NIC's address is dmzd's, left by the previous
// configuration, and goes with that file in this apply, so the NIC is unused, not outside (run 955: hostb's HA link ens20 still held 10.254.0.2 from the
// vip-ha configuration when the single-node one was applied; the second apply then found it idle and changed).
// released are the unused NICs that still hold such an address: the apply flushes it once networkd has reloaded.
func ClassifyNICs(ipJSON string, x Extras, owned map[string]bool) (unused, released []string, outside map[string][]string, err error) {
	outside = map[string][]string{}
	if strings.TrimSpace(ipJSON) == "" {
		return nil, nil, outside, nil
	}
	var links []ipAddrLink
	if err := json.Unmarshal([]byte(ipJSON), &links); err != nil {
		return nil, nil, nil, err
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
			if !owned[l.Ifname] && !owned[strings.ToLower(l.Address)] {
				outside[l.Ifname] = global
				continue
			}
			released = append(released, l.Ifname)
		}
		unused = append(unused, l.Ifname)
	}
	sort.Strings(unused)
	sort.Strings(released)
	return unused, released, outside, nil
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
	unused, released, outside, err := ClassifyNICs(r.Stdout, e.in.Extras, e.dmzNetworkNICs())
	if err != nil {
		e.say("unused NICs: cannot read ip addr show (%v): no NIC is marked as unused this time", err)
		return false
	}
	names := make([]string, 0, len(outside))
	for n := range outside {
		names = append(names, n)
	}
	sort.Strings(names)
	kept := names[:0]
	view := map[string]string{}
	for _, n := range names { // networkd's view: a leftover it removes itself at the next reconfigure is not outside dmzd's control
		st := e.run(ctx, "networkctl", "status", n, "--json=short")
		if !st.OK() {
			view[n] = "networkctl status failed: " + strings.TrimSpace(st.Stderr)
		} else {
			view[n] = NetworkdView(st.Stdout)
		}
		if st.OK() && NetworkdReleases(st.Stdout, outside[n], e.fileGone) {
			e.say("unused NICs: %s holds %s that networkd did not set (left by an earlier configuration) on a link it manages: the NIC is unused",
				n, strings.Join(outside[n], ", "))
			unused = append(unused, n)
			released = append(released, n)
			delete(outside, n)
			continue
		}
		kept = append(kept, n)
	}
	names = kept
	sort.Strings(unused)
	sort.Strings(released)
	for _, n := range names {
		e.say("%s", OutsideNICError(n, outside[n]))
		e.say("unused NICs: %s, networkd's view: %s", n, view[n])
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
	if len(released) > 0 {
		e.released = released
		e.fact("nic-released", fmt.Sprint(released))
	}
	return true
}

// fileGone reports whether path is no longer on disk (NetworkdReleases).
func (e *Engine) fileGone(path string) bool {
	_, err := e.FS.Stat(path)
	return errors.Is(err, fs.ErrNotExist)
}

// dmzNetworkNICs is every NIC name and lower-case MAC that a [Match] section of one of dmzd's own .network files on disk names now (R-NET-13). The unused-NIC
// files are left out: a NIC they match holds no address dmzd gave it.
func (e *Engine) dmzNetworkNICs() map[string]bool {
	owned := map[string]bool{}
	files, _ := e.FS.Glob("/etc/systemd/network/*-dmz-*.network")
	for _, f := range files {
		if strings.HasPrefix(f, UnusedNICPrefix) {
			continue
		}
		b, err := e.FS.ReadFile(f)
		if err != nil {
			continue
		}
		inMatch := false
		for _, ln := range strings.Split(string(b), "\n") {
			ln = strings.TrimSpace(ln)
			if strings.HasPrefix(ln, "[") {
				inMatch = ln == "[Match]"
				continue
			}
			k, v, ok := strings.Cut(ln, "=")
			if !inMatch || !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "Name":
				for _, n := range strings.Fields(v) {
					owned[n] = true
				}
			case "MACAddress", "PermanentMACAddress":
				for _, m := range strings.Fields(v) {
					owned[strings.ToLower(m)] = true
				}
			}
		}
	}
	return owned
}

// flushReleased runs after networkd reloads (R-NET-13): an unused NIC that held an address from one of dmzd's own files keeps it when networkd stops
// managing the link, so the apply flushes its global addresses. Nothing else touches the NIC.
func (e *Engine) flushReleased(ctx context.Context) {
	for _, n := range e.released {
		if r := e.run(ctx, "ip", "addr", "flush", "dev", n, "scope", "global"); !r.OK() {
			e.say("unused NICs: %s: ip addr flush failed (%s): its old address stays until the next boot", n, strings.TrimSpace(r.Stderr))
			continue
		}
		e.say("unused NICs: %s is no longer in the configuration: its address from the previous configuration is removed", n)
	}
	e.released = nil
}

// networkdLink is the part of `networkctl status <nic> --json=short` that NetworkdReleases reads.
type networkdLink struct {
	AdministrativeState string `json:"AdministrativeState"`
	NetworkFile         string `json:"NetworkFile"`
	Addresses           []struct {
		AddressString string `json:"AddressString"`
		ConfigSource  string `json:"ConfigSource"`
	} `json:"Addresses"`
}

// NetworkdReleases reports whether the global addresses of an unnamed NIC are leftovers that networkd removes by itself (R-NET-13; rig run 959: hosta's
// ens20 kept 10.254.0.1 after the rig's rollback removed dmzd's file for it, networkd dropped it when the apply reloaded, and the second apply changed):
// the link is managed by networkd and every one of the addresses is foreign to it (ConfigSource "foreign"), or the link's .network file is one of dmzd's
// own. An address networkd set from another file (static or DHCP: the admin's, perhaps the session's), or any address on a link networkd does not manage,
// stays outside dmzd's control.
//
// gone reports a path that is no longer on disk. When the .network file networkd names for the link is gone, a static address it set is a leftover too:
// networkd still shows the file it loaded until the apply reloads it, and then drops the address (rig run 970: the rig removed its own ens20 file just
// before the apply, the first apply saw "static" from that file and reported the NIC outside, the second released it). A DHCP address is not: the
// catch-all can lease it again.
func NetworkdReleases(statusJSON string, addrs []string, gone func(string) bool) bool {
	var l networkdLink
	if err := json.Unmarshal([]byte(statusJSON), &l); err != nil || len(addrs) == 0 {
		return false
	}
	if l.AdministrativeState == "" || l.AdministrativeState == "unmanaged" || l.AdministrativeState == "linger" {
		return false
	}
	if strings.Contains(path.Base(l.NetworkFile), "-dmz-") && !strings.HasPrefix(l.NetworkFile, UnusedNICPrefix) {
		return true
	}
	src := map[string]string{}
	for _, a := range l.Addresses {
		src[a.AddressString] = a.ConfigSource
	}
	fileGone := l.NetworkFile != "" && gone != nil && gone(l.NetworkFile)
	for _, a := range addrs {
		if src[a] != "foreign" && !(fileGone && src[a] == "static") {
			return false
		}
	}
	return true
}

// NetworkdView is one line of what NetworkdReleases read, said with an outside NIC so that the reason for the verdict is in the apply's output (R-NET-13,
// rig run 966: the first apply reported hosta's ens20 outside and the second released it).
func NetworkdView(statusJSON string) string {
	var l networkdLink
	if err := json.Unmarshal([]byte(statusJSON), &l); err != nil {
		return "unreadable: " + err.Error()
	}
	addrs := make([]string, 0, len(l.Addresses))
	for _, a := range l.Addresses {
		addrs = append(addrs, a.AddressString+"="+a.ConfigSource)
	}
	return fmt.Sprintf("state=%q file=%q addresses=[%s]", l.AdministrativeState, l.NetworkFile, strings.Join(addrs, " "))
}
