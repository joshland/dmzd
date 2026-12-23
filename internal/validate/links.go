// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"strings"
)

// link is a declared entry of `links:`.
type link struct {
	name, kind, path string
	d                dict
}

// links is the declared set in declaration order (R-VAL-23 to R-VAL-58).
type links struct {
	list []*link
	by   map[string]*link
}

func (l *links) has(name string) bool { _, ok := l.by[name]; return ok }

func (l *links) lookup(v any) *link {
	s, ok := v.(string)
	if !ok {
		return nil
	}
	return l.by[s]
}

var linkKeys = map[string][]string{
	"ethernet": {"name", "kind", "match", "mtu", "nic"},
	"bond":     {"name", "kind", "mode", "lacp_rate", "hash", "miimon", "primary", "members", "mtu"},
	"bridge":   {"name", "kind", "members", "stp", "vlan_filtering", "mtu"},
	"vlan":     {"name", "kind", "parent", "id", "mtu"},
}

var memberKeys = map[string][]string{
	"bond":   {"match", "link"},
	"bridge": {"match", "link", "vlans", "pvid", "untagged"},
}

// members is a link's `members` as the cross-checks read it: a list, else empty (a non-list is reported where members are validated).
func (l *link) members() []any {
	m, _ := get(l.d, "members").([]any)
	return m
}

// getOr is d.get(k) or [].
func getOr(d dict, k string) any {
	v := get(d, k)
	if !truthy(v) {
		return nil
	}
	return v
}

// memberRef is `e if isinstance(e, str) else e.get("link")` for a member entry; ok is false for other member types.
func memberRef(e any) (any, bool) {
	switch e := e.(type) {
	case string:
		return e, true
	case dict:
		return get(e, "link"), true
	}
	return nil, false
}

func (r *run) effMTU(l *link) int64 {
	if v := getd(l.d, "mtu", int64(1500)); intIn(v, 68, 9216) {
		n, _ := asBig(v)
		return n.Int64()
	}
	return 1500
}

func (r *run) checkLinks(raw any) *links {
	decl := &links{by: map[string]*link{}}
	if raw == nil {
		return decl
	}
	list, ok := raw.([]any)
	if !ok {
		r.err("links", "must be a list")
		return decl
	}
	for i, e := range list {
		path := fmt.Sprintf("links[%d]", i)
		d, ok := e.(dict)
		if !ok {
			r.err(path, "must be a mapping")
			continue
		}
		var def any
		if has(d, "match") {
			def = "ethernet"
		}
		kindV := getd(d, "kind", def)
		if !isStr(kindV, "ethernet", "bond", "bridge", "vlan") {
			r.err(path+".kind", "must be one of ethernet, bond, bridge, vlan")
			continue
		}
		kind := kindV.(string)
		for _, k := range d.Keys() {
			if !inKeys(linkKeys[kind], k) {
				// R-CFG-7: a link's key set depends on its kind
				r.err(path+"."+pystr(k), "unknown key for kind '"+kind+"'")
			}
		}
		nameV := get(d, "name")
		name := pystr(nameV)
		if !matchStr(reIfname, nameV) || isReserved(name) {
			r.err(path+".name", "invalid interface name '"+name+"'")
			continue
		}
		if decl.has(name) {
			r.err(path+".name", "'"+name+"' is already declared")
			continue
		}
		l := &link{name: name, kind: kind, path: path, d: d}
		decl.by[name] = l
		decl.list = append(decl.list, l)
	}

	masters := map[[2]string]string{}
	for _, l := range decl.list {
		d, path, kind := l.d, l.path, l.kind
		if has(d, "mtu") && !intIn(get(d, "mtu"), 68, 9216) {
			r.err(path+".mtu", "must be an integer 68-9216")
		}
		if has(d, "nic") {
			r.checkNIC(path+".nic", get(d, "nic"))
		}
		switch kind {
		case "ethernet":
			m, ok := get(d, "match").(dict)
			if !ok || m.Len() == 0 {
				r.err(path+".match", "required ({mac: ...} or {name: ...})")
				continue
			}
			for _, k := range m.Keys() {
				if !inKeys(matchKeys, k) {
					r.err(path+".match."+pystr(k), "unknown key")
				}
			}
			if nonstr(get(m, "name")) {
				r.err(path+".match.name", mustBeString)
			} else if n := get(m, "name"); truthy(n) && !matchStr(reMatchName, n) { // R-SEC-57: as wan, lan and a member (report-181)
				r.err(path+".match.name", badMatchName)
			}
			if has(m, "mac") {
				chk(r, path+".match.mac", normMAC(get(m, "mac")))
			}
		case "vlan":
			par := get(d, "parent")
			if pl := decl.lookup(par); pl == nil {
				r.err(path+".parent", "'"+pystr(par)+"' is not a declared link")
			} else if pl.kind == "vlan" {
				r.err(path+".parent", "'"+pystr(par)+"' is a vlan; stacking VLANs (QinQ) is not supported")
			}
			if !intIn(get(d, "id"), 1, 4094) {
				r.err(path+".id", "required, an integer 1-4094")
			}
		default:
			r.checkMaster(decl, l, masters)
		}
	}

	// VLAN ids unique per parent
	ids := map[[2]string]string{}
	for _, l := range decl.list {
		if l.kind != "vlan" {
			continue
		}
		pl := decl.lookup(get(l.d, "parent"))
		if pl == nil || !intIn(get(l.d, "id"), 1, 4094) {
			continue
		}
		id, _ := asBig(get(l.d, "id"))
		k := [2]string{pl.name, id.String()}
		if prev, dup := ids[k]; dup {
			r.err(l.path+".id", fmt.Sprintf("VLAN %s on '%s' is already used by '%s'", id, pl.name, prev))
		}
		ids[k] = l.name
	}

	// cycles (vlan -> parent, master -> declared members)
	edges := map[string][]string{}
	for _, l := range decl.list {
		switch l.kind {
		case "vlan":
			if s, ok := get(l.d, "parent").(string); ok {
				edges[l.name] = []string{s}
			}
		case "bond", "bridge":
			for _, e := range l.members() {
				if ref, ok := memberRef(e); ok {
					if s, isS := ref.(string); isS {
						edges[l.name] = append(edges[l.name], s)
					}
				}
			}
		}
	}
	state := map[string]int{}
	var visit func(n string, stack []string)
	visit = func(n string, stack []string) {
		switch state[n] {
		case 2:
			return
		case 1:
			r.err("links", "cycle through "+strings.Join(append(append([]string{}, stack...), n), " -> "))
			return
		}
		state[n] = 1
		for _, c := range edges[n] {
			if decl.has(c) {
				visit(c, append(append([]string{}, stack...), n))
			}
		}
		state[n] = 2
	}
	for _, l := range decl.list {
		visit(l.name, nil)
	}

	// MTU: a VLAN, bond or bridge cannot exceed its parent / members
	for _, l := range decl.list {
		if !has(l.d, "mtu") || !intIn(get(l.d, "mtu"), 68, 9216) {
			continue
		}
		mtu, _ := asBig(get(l.d, "mtu"))
		m := mtu.Int64()
		switch l.kind {
		case "vlan":
			if pl := decl.lookup(get(l.d, "parent")); pl != nil && m > r.effMTU(pl) {
				r.err(l.path+".mtu", fmt.Sprintf("%d exceeds the parent '%s' (%d)", m, pl.name, r.effMTU(pl)))
			}
		case "bond", "bridge":
			for _, e := range l.members() {
				ref, ok := memberRef(e)
				if !ok {
					continue
				}
				if ml := decl.lookup(ref); ml != nil && m > r.effMTU(ml) {
					r.err(l.path+".mtu", fmt.Sprintf("%d exceeds the member '%s' (%d)", m, ml.name, r.effMTU(ml)))
				}
			}
		}
	}
	return decl
}

// checkMaster is the bond/bridge branch of pass 2 (R-VAL-36 to R-VAL-54).
func (r *run) checkMaster(decl *links, l *link, masters map[[2]string]string) {
	d, path, kind := l.d, l.path, l.kind
	mem, ok := get(d, "members").([]any)
	if !ok || len(mem) == 0 {
		r.err(path+".members", "required, a non-empty list")
		return
	}
	seen := map[[2]string]bool{}
	for j, e := range mem {
		mp := fmt.Sprintf("%s.members[%d]", path, j)
		if s, isS := e.(string); isS {
			m := newLinkMember(s)
			e = m
		}
		ed, ok := e.(dict)
		if !ok {
			r.err(mp, "must be a link name or a mapping")
			continue
		}
		for _, k := range ed.Keys() {
			if !inKeys(memberKeys[kind], k) {
				r.err(mp+"."+pystr(k), "unknown key for a "+kind+" member")
			}
		}
		if has(ed, "match") == has(ed, "link") {
			r.err(mp, "exactly one of 'match' or 'link' is required")
			continue
		}
		var key [2]string
		if has(ed, "link") {
			ref := get(ed, "link")
			rl := decl.lookup(ref)
			if rl == nil {
				r.err(mp+".link", "'"+pystr(ref)+"' is not a declared link")
				continue
			}
			allowed := []string{"ethernet"}
			if kind != "bond" {
				allowed = []string{"ethernet", "bond"}
			}
			if !isStr(rl.kind, allowed...) {
				r.err(mp+".link", fmt.Sprintf("'%s' is a %s; a %s takes %s members", pystr(ref), rl.kind, kind, strings.Join(allowed, " or ")))
			}
			key = [2]string{"link", rl.name}
		} else {
			mm, ok := get(ed, "match").(dict)
			bad := !ok || mm.Len() == 0
			if !bad {
				for _, k := range mm.Keys() {
					if !inKeys(matchKeys, k) {
						bad = true
					}
				}
			}
			if bad {
				r.err(mp+".match", "use {mac: ...} or {name: ...}")
				continue
			}
			if nonstr(get(mm, "name")) {
				r.err(mp+".match.name", mustBeString)
				continue
			}
			if n := get(mm, "name"); truthy(n) && !matchStr(reMatchName, n) { // R-SEC-57
				r.err(mp+".match.name", badMatchName)
				continue
			}
			if has(mm, "mac") {
				mac, ok := chk(r, mp+".match.mac", normMAC(get(mm, "mac")))
				if !ok {
					continue
				}
				key = [2]string{"mac", mac}
			} else {
				key = [2]string{"name", pystr(get(mm, "name"))}
			}
		}
		if seen[key] {
			r.err(mp, "member listed twice")
		}
		seen[key] = true
		if m, in := masters[key]; in && m != l.name {
			r.err(mp, "already a member of '"+m+"'; a device is a member of at most one bond or bridge")
		}
		masters[key] = l.name
		for _, x := range []string{"vlans", "pvid", "untagged"} {
			if has(ed, x) {
				if !truthy(get(d, "vlan_filtering")) {
					r.err(mp+"."+x, "only with vlan_filtering: true on the bridge")
				}
				break
			}
		}
		for _, x := range []string{"vlans", "untagged"} {
			if has(ed, x) {
				if lst, ok := get(ed, x).([]any); !ok || !allIDs(lst) {
					r.err(mp+"."+x, "a list of VLAN ids 1-4094")
				}
			}
		}
		if has(ed, "pvid") && !intIn(get(ed, "pvid"), 1, 4094) {
			r.err(mp+".pvid", "a VLAN id 1-4094")
		}
		// R-VAL-458 (Q-NET-3): an untagged VLAN the member does not carry (not in vlans, not its pvid) renders nothing
		if ul, ok := get(ed, "untagged").([]any); ok && allIDs(ul) {
			carried := map[string]bool{}
			if vl, ok := get(ed, "vlans").([]any); ok {
				for _, v := range vl {
					carried[pystr(v)] = true
				}
			}
			if has(ed, "pvid") {
				carried[pystr(get(ed, "pvid"))] = true
			}
			for _, u := range ul {
				if !carried[pystr(u)] {
					r.err(mp+".untagged", "VLAN "+pystr(u)+" is in neither vlans nor pvid of this member, so it would render nothing")
				}
			}
		}
	}
	if kind == "bond" {
		mode := getd(d, "mode", "802.3ad")
		if !isStr(mode, "802.3ad", "active-backup", "balance-xor") {
			r.err(path+".mode", "must be one of 802.3ad, active-backup, balance-xor")
		}
		if has(d, "lacp_rate") && (!isStr(mode, "802.3ad") || !isStr(get(d, "lacp_rate"), "fast", "slow")) {
			r.err(path+".lacp_rate", "'fast' or 'slow', only with mode 802.3ad")
		}
		if has(d, "hash") && (isStr(mode, "active-backup") || !isStr(get(d, "hash"), "layer2", "layer2+3", "layer3+4")) {
			r.err(path+".hash", "one of layer2, layer2+3, layer3+4, not with active-backup")
		}
		if has(d, "miimon") && !intIn(get(d, "miimon"), 1, 60000) {
			r.err(path+".miimon", "milliseconds, 1-60000")
		}
		if has(d, "primary") {
			found := false
			for _, e := range mem {
				var ref any = e
				if ed, ok := e.(dict); ok && has(ed, "link") {
					ref = get(ed, "link")
				}
				if pyEq(get(d, "primary"), ref) {
					found = true
				}
			}
			if !isStr(mode, "active-backup") || !found {
				r.err(path+".primary", "a member link name, only with mode active-backup")
			}
		}
	} else {
		for _, k := range []string{"stp", "vlan_filtering"} {
			if has(d, k) && !isBool(get(d, k)) {
				r.err(path+"."+k, "must be true or false")
			}
		}
	}
}

func allIDs(l []any) bool {
	for _, v := range l {
		if !intIn(v, 1, 4094) {
			return false
		}
	}
	return true
}

func newLinkMember(name string) dict {
	m := emptyDictNew()
	m.Set("link", name)
	return m
}
