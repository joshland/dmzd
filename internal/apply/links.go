// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// liveLink is what R-APPLY-15 reads of a running device.
type liveLink struct {
	Kind, Parent, Master string
	ID                   any
	Local, Remote        string
	TTL                  any
}

type ipLink struct {
	Ifname   string   `json:"ifname"`
	Link     any      `json:"link"`
	Master   string   `json:"master"`
	Address  string   `json:"address"`
	Flags    []string `json:"flags"`
	Linkinfo struct {
		Kind string `json:"info_kind"`
		Data struct {
			ID     any    `json:"id"`
			Local  string `json:"local"`
			Remote string `json:"remote"`
			TTL    any    `json:"ttl"`
		} `json:"info_data"`
	} `json:"linkinfo"`
}

// parseIPLink reads `ip -d -j link show` (netlinks.parse_ip_link).
func parseIPLink(text string) (map[string]liveLink, []ipLink, error) {
	var raw []ipLink
	if strings.TrimSpace(text) != "" {
		if err := json.Unmarshal([]byte(text), &raw); err != nil {
			return nil, nil, err
		}
	}
	out := map[string]liveLink{}
	for _, j := range raw {
		l := liveLink{Kind: j.Linkinfo.Kind, Master: j.Master, ID: j.Linkinfo.Data.ID, Local: j.Linkinfo.Data.Local, Remote: j.Linkinfo.Data.Remote, TTL: j.Linkinfo.Data.TTL}
		if l.Local == "" {
			l.Local = "any"
		}
		if l.Kind == "vlan" {
			if s, ok := j.Link.(string); ok {
				l.Parent = s
			}
		}
		out[j.Ifname] = l
	}
	return out, raw, nil
}

var nameRE = regexp.MustCompile(`(?m)^Name=(\S+)`)

// netdevFiles maps the name each formula .netdev file declares to its path (netlinks.netdev_files), in sorted path order.
func (e *Engine) netdevFiles() (names []string, byName map[string]string) {
	a, _ := e.FS.Glob("/etc/systemd/network/*-dmz-link-*.netdev")
	b, _ := e.FS.Glob("/etc/systemd/network/*-dmz-tunnel-*.netdev")
	files := append(a, b...)
	sort.Strings(files)
	byName = map[string]string{}
	for _, f := range files {
		data, err := e.FS.ReadFile(f)
		if err != nil {
			continue
		}
		if m := nameRE.FindStringSubmatch(string(data)); m != nil {
			if _, dup := byName[m[1]]; !dup {
				names = append(names, m[1])
			}
			byName[m[1]] = f
		}
	}
	return names, byName
}

type drop struct{ Name, Why string }

var liveKinds = map[string]bool{"vlan": true, "bond": true, "bridge": true, "sit": true}

func numStr(v any) string {
	switch n := v.(type) {
	case nil:
		return "None"
	case float64:
		return fmt.Sprintf("%d", int64(n))
	}
	return fmt.Sprint(v)
}

// planDrops is netlinks.plan_drops (R-APPLY-15, R-APPLY-16). A sit tunnel whose planned local is "any" is not drift when the live local differs (Q-V6-1).
// R-SEC-27: never delete the device the management session arrives on, nor what it depends on
func planDrops(live map[string]liveLink, old []string, planned []VLink, mgmt []string, force bool) (drops []drop, blocked []string) {
	want := map[string]VLink{}
	var names []string
	seen := map[string]bool{}
	for _, n := range old {
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	for _, p := range planned {
		want[p.Name] = p
		if !seen[p.Name] {
			seen[p.Name] = true
			names = append(names, p.Name)
		}
	}
	why := map[string]string{}
	var order []string
	for _, name := range names {
		cur, ok := live[name]
		if !ok || !liveKinds[cur.Kind] {
			continue
		}
		p, planned := want[name]
		switch {
		case !planned:
			why[name] = "no longer in links:"
		case cur.Kind != p.Kind:
			why[name] = fmt.Sprintf("is a %s, the plan wants a %s", cur.Kind, p.Kind)
		case p.Kind == "vlan" && (cur.Parent != p.Parent || numStr(cur.ID) != fmt.Sprint(p.ID)):
			why[name] = fmt.Sprintf("VLAN %s on %s, the plan wants VLAN %d on %s", numStr(cur.ID), cur.Parent, p.ID, p.Parent)
		// report-18: a plan with no local leaves it to the WAN (networkd, or the shared-WAN pivot
		// fills in the lease); a live local is then not drift. A pinned local still is. The plan writes an unset local as "any" (options.go): the same as "" here
		// (report-31: every apply on the active rig-sa node recreated he-wan0 and try-restarted kea, knot and dnsdist).
		case p.Kind == "sit" && ((p.Local != "" && p.Local != "any" && cur.Local != p.Local) || cur.Remote != p.Remote || numStr(cur.TTL) != fmt.Sprint(p.TTL)):
			why[name] = fmt.Sprintf("tunnel %s -> %s ttl %s, the plan wants %s -> %s ttl %d", cur.Local, cur.Remote, numStr(cur.TTL), orAny(p.Local), p.Remote, p.TTL)
		default:
			continue
		}
		order = append(order, name)
	}
	// VLANs before the bridge or bond they sit on
	sort.SliceStable(order, func(i, j int) bool {
		a, b := 1, 1
		if live[order[i]].Kind == "vlan" {
			a = 0
		}
		if live[order[j]].Kind == "vlan" {
			b = 0
		}
		return a < b
	})
	for _, n := range order {
		drops = append(drops, drop{n, why[n]})
		for _, md := range mgmt {
			if !force && md != "" && (md == n || live[md].Master == n) {
				blocked = append(blocked, n)
				break
			}
		}
	}
	return drops, blocked
}

// foreignVLANs is R-APPLY-66 (report-180): a live VLAN device that dmzd neither made nor plans (not a candidate of R-APPLY-15) but that sits on the
// parent of a planned VLAN with the same id. The kernel allows one VLAN id per parent, so networkd could not make the planned one while it exists: an
// OS install that put its WAN, LAN and management on VLANs of one NIC (Arch's own networkd files, eth0.421) leaves exactly that. The planned VLAN's
// parent is a link name; the live parent is the NIC's kernel name before the takeover renames it, so the parent matches by the link's name, its match
// name, or the live device with its MAC. takes maps each dropped device to the planned VLAN that takes its id.
func foreignVLANs(live map[string]liveLink, raw []ipLink, candidates map[string]bool, planned []VLink, links []Link) (drops []drop, takes map[string]string) {
	takes = map[string]string{}
	parents := func(p string) map[string]bool {
		out := map[string]bool{p: true}
		for _, l := range links {
			if l.Name != p {
				continue
			}
			if l.MatchName != "" {
				out[l.MatchName] = true
			}
			for _, r := range raw {
				if l.Mac != "" && strings.EqualFold(r.Address, l.Mac) && r.Linkinfo.Kind == "" {
					out[r.Ifname] = true
				}
			}
		}
		return out
	}
	var names []string
	for n := range live {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		cur := live[n]
		if cur.Kind != "vlan" || candidates[n] {
			continue
		}
		for _, p := range planned {
			if p.Kind != "vlan" || numStr(cur.ID) != fmt.Sprint(p.ID) || !parents(p.Parent)[cur.Parent] {
				continue
			}
			drops = append(drops, drop{n, fmt.Sprintf("VLAN %s on %s is not dmzd's; %s takes that VLAN", numStr(cur.ID), cur.Parent, p.Name)})
			takes[n] = p.Name
			break
		}
	}
	return drops, takes
}

// plannedAddrs is the addresses (without their prefix length) the plan's networkd files give to the interface name: the Address= lines of every
// .network file whose [Match] Name= is that name.
func plannedAddrs(files []string, name string) map[string]bool {
	out := map[string]bool{}
	for _, f := range files {
		matched := false
		for _, line := range strings.Split(f, "\n") {
			line = strings.TrimSpace(line)
			if v, ok := strings.CutPrefix(line, "Name="); ok && !matched {
				for _, n := range strings.Fields(v) {
					if n == name {
						matched = true
					}
				}
			}
			if v, ok := strings.CutPrefix(line, "Address="); ok && matched {
				a, _, _ := strings.Cut(strings.TrimSpace(v), "/")
				out[a] = true
			}
		}
	}
	return out
}

func orAny(s string) string {
	if s == "" {
		return "any"
	}
	return s
}

// managementDevs is R-APPLY-16 with Q-APPLY-6: the devices named explicitly, and `dev` of `ip -j route get <client>` for the address of the
// client that runs the apply (the API client's address, or the first field of $SSH_CONNECTION). The explicit setting wins: with it, no route
// is looked up.
func (e *Engine) managementDevs(ctx context.Context) []string {
	if len(e.Opt.ManagementDevices) > 0 {
		return e.Opt.ManagementDevices
	}
	client := e.Opt.ClientAddr
	if client == "" {
		if f := strings.Fields(e.Opt.SSHConnection); len(f) > 0 {
			client = f[0]
		}
	}
	if client == "" {
		return nil
	}
	r := e.run(ctx, "ip", "-j", "route", "get", client)
	if !r.OK() {
		return nil
	}
	var routes []struct {
		Dev     string `json:"dev"`
		Prefsrc string `json:"prefsrc"`
	}
	if json.Unmarshal([]byte(r.Stdout), &routes) != nil || len(routes) == 0 || routes[0].Dev == "" {
		return nil
	}
	e.mgmtSrc = routes[0].Prefsrc
	return []string{routes[0].Dev}
}

// virtualLinks is step 9: R-APPLY-15 to R-APPLY-17.
func (e *Engine) virtualLinks(ctx context.Context) error {
	r := e.run(ctx, "ip", "-d", "-j", "link", "show")
	if !r.OK() {
		return fail("ip link show failed: %s", strings.TrimSpace(r.Stderr))
	}
	live, raw, err := parseIPLink(r.Stdout)
	if err != nil {
		return fail("ip link show failed: %v", err)
	}
	old, byName := e.netdevFiles()
	for _, n := range append(append([]string{}, old...), vlNames(e.in.Extras.VirtualLinks)...) {
		if l, ok := live[n]; ok {
			e.fact("link:"+n, fmt.Sprintf("%s %s %s %s %s %s %s", l.Kind, l.Parent, numStr(l.ID), l.Master, l.Local, l.Remote, numStr(l.TTL)))
		}
	}
	mgmt := e.managementDevs(ctx)
	drops, blocked := planDrops(live, old, e.in.Extras.VirtualLinks, mgmt, e.Opt.ForceNetwork)
	// R-APPLY-66: the foreign VLANs in the way of planned ones. One that carries the management session is blocked as in R-APPLY-16, unless the
	// planned VLAN that takes its id carries the session's own address: then the session moves to it (same parent, same MAC, same address).
	cand := map[string]bool{}
	for _, n := range append(append([]string{}, old...), vlNames(e.in.Extras.VirtualLinks)...) {
		cand[n] = true
	}
	foreign, takes := foreignVLANs(live, raw, cand, e.in.Extras.VirtualLinks, e.in.Extras.Links)
	if len(foreign) > 0 {
		var files []string
		if e.in.Plan != nil {
			for _, f := range e.in.Plan.Files {
				if strings.HasPrefix(f.Path, "/etc/systemd/network/") && strings.HasSuffix(f.Path, ".network") {
					files = append(files, f.Content)
				}
			}
		}
		for i, d := range foreign {
			for _, md := range mgmt {
				if md != d.Name {
					continue
				}
				if e.mgmtSrc != "" && plannedAddrs(files, takes[d.Name])[e.mgmtSrc] {
					foreign[i].Why += fmt.Sprintf(", with the address of your session (%s)", e.mgmtSrc)
				} else if !e.Opt.ForceNetwork {
					blocked = append(blocked, d.Name)
				}
			}
		}
		drops = append(foreign, drops...)
	}
	for _, d := range drops {
		e.report.Drops = append(e.report.Drops, LinkDrop(d))
	}
	if len(blocked) > 0 {
		e.report.Blocked = blocked
		return fail("this apply would delete %s, the link your management session (%s) uses; run it from the console, or accept the cut with `dmzctl apply --force-network`", strings.Join(blocked, ", "), strings.Join(mgmt, ", "))
	}
	if len(drops) > 0 {
		e.dropped = true
	}
	for _, d := range drops {
		e.droppedNames = append(e.droppedNames, d.Name)
		if o := e.in.Extras.LinkOverlay; o.Active() && d.Name == o.Iface {
			e.overlayDropped = true
		}
		if e.Opt.Check {
			e.report.change("would delete %s (%s)", d.Name, d.Why)
			continue
		}
		if r := e.run(ctx, "ip", "link", "del", d.Name); !r.OK() {
			if still := e.run(ctx, "ip", "link", "show", d.Name); still.OK() {
				return fail("cannot delete %s: %s", d.Name, strings.TrimSpace(r.Stderr))
			}
		}
		e.report.change("deleted %s (%s)", d.Name, d.Why)
	}
	if !e.Opt.Check {
		planned := map[string]bool{}
		for _, p := range e.in.Extras.VirtualLinks {
			planned[p.Name] = true
		}
		for _, n := range old {
			if !planned[n] {
				_ = e.FS.Remove(byName[n])
			}
		}
	}
	return nil
}

func vlNames(v []VLink) []string {
	var out []string
	for _, x := range v {
		out = append(out, x.Name)
	}
	return out
}

// Sleep is replaced in tests.
var Sleep = time.Sleep

// waitLinks is R-APPLY-18: every planned virtual link, 21 attempts one second apart.
func (e *Engine) waitLinks(ctx context.Context) error {
	for _, v := range e.in.Extras.VirtualLinks {
		ok := false
		for i := 0; i < 21; i++ {
			if e.run(ctx, "ip", "link", "show", v.Name).OK() {
				ok = true
				break
			}
			if i < 20 {
				Sleep(time.Second)
			}
		}
		if !ok {
			return fail("the virtual link %s did not come up", v.Name)
		}
	}
	return nil
}

// linkPreflight is R-APPLY-21: every expected NIC exists under its configured name.
func (e *Engine) linkPreflight(ctx context.Context) error {
	read := func() ([]ipLink, error) {
		r := e.run(ctx, "ip", "-j", "link", "show")
		if !r.OK() {
			return nil, fail("ip link show failed: %s", strings.TrimSpace(r.Stderr))
		}
		_, raw, err := parseIPLink(r.Stdout)
		return raw, err
	}
	links, err := read()
	if err != nil {
		return err
	}
	has := func(links []ipLink, n string) bool {
		for _, l := range links {
			if l.Ifname == n {
				return true
			}
		}
		return false
	}
	missing := func(links []ipLink) []Link {
		var out []Link
		for _, l := range e.in.Extras.Links {
			if !has(links, l.Name) {
				out = append(out, l)
			}
		}
		return out
	}
	m := missing(links)
	for _, l := range m {
		e.fact("nic-missing:"+l.Name, l.Mac)
	}
	// R-APPLY-21: a NIC that is administratively down carries nothing, so renaming it drops nothing; it is renamed without
	// dmz_rename_links (a zone added to a running box, report-50: through dmzd the failed preflight rolled the new .link file back, so neither
	// a reboot nor a second apply could ever name it)
	idle := func(n string) bool {
		for _, x := range links {
			if x.Ifname == n {
				for _, f := range x.Flags {
					if f == "UP" {
						return false
					}
				}
				return true
			}
		}
		return false
	}
	if len(m) > 0 && !e.Opt.Check {
		renamed := false
		for _, l := range m {
			old := ""
			for _, x := range links {
				if l.Mac != "" && strings.EqualFold(x.Address, l.Mac) {
					old = x.Ifname
					break
				}
			}
			if old == "" && l.MatchName != "" && has(links, l.MatchName) {
				old = l.MatchName
			}
			if old == "" || !(e.Opt.RenameLinks || idle(old)) {
				continue
			}
			renamed = true
			e.Run.Run(ctx, Cmd{Argv: []string{"sh", "-ec", `ip link set dev "$0" down; ip link set dev "$0" name "$1"; ip link set dev "$1" up`, old, l.Name}})
			e.report.change("renamed %s to %s", old, l.Name)
		}
		if renamed || e.Opt.RenameLinks {
			e.run(ctx, "networkctl", "reload")
			if links, err = read(); err != nil {
				return err
			}
			m = missing(links)
		}
	}
	if len(m) > 0 && !e.Opt.Check {
		var b strings.Builder
		b.WriteString("These interfaces are not named as configured yet:\n")
		for _, l := range m {
			mac := l.Mac
			if mac == "" {
				mac = "n/a"
			}
			fmt.Fprintf(&b, "  %s  (MAC %s)\n", l.Name, mac)
		}
		b.WriteString("The .link files are installed, but a NIC is only renamed when udev next\nprocesses it. Either reboot and run the apply again, or re-run with\n-e dmz_rename_links=true to rename them now (each link drops briefly, so use\nthe console, not an SSH session over one of them).")
		return fail("%s", b.String())
	}
	return nil
}
