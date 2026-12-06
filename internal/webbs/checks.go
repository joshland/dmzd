// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// R-WEB-51 (Q-WEB-9): two checks that refuse rather than warn, each with a named override. This file holds the pure parts: the DHCP overlap of a document and the
// ping of the planned addresses through a Pinger. The flow (checks_flow.go) shows them and blocks the ending.

// The names of the overrides (`override: dhcp-overlap`, `override: address-in-use`).
const (
	KindDHCPOverlap  = "dhcp-overlap"
	KindAddressInUse = "address-in-use"
)

// OverrideKinds are the overrides the admin can name, in the order they are shown.
var OverrideKinds = []string{KindDHCPOverlap, KindAddressInUse}

// Finding is one problem a check found. It names the address, the cause and the fix. A Warning is shown but never refuses (a ping that could not be sent).
type Finding struct {
	Kind    string // KindDHCPOverlap or KindAddressInUse
	Addr    string
	Cause   string
	Fix     string
	Warning bool
	// Unchecked: the check could not run (no device to ping from); shown on the review, it colours no box (R-WEB-68)
	Unchecked bool
}

// Text is the finding in one sentence.
func (f Finding) Text() string {
	return fmt.Sprintf("%s: %s. Fix: %s.", f.Addr, f.Cause, f.Fix)
}

// staticAddr is an address that is fixed elsewhere in the document, and where.
type staticAddr struct {
	addr  netip.Addr
	where string
	own   bool // an address this node (or the pair) would put on itself: pinged by AddressInUse
}

func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func asList(v any) []any         { l, _ := v.([]any); return l }

func chkAddr(v any) (netip.Addr, bool) {
	s, ok := v.(string)
	if !ok {
		return netip.Addr{}, false
	}
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr(), true
	}
	a, err := netip.ParseAddr(s)
	return a, err == nil
}

// lanZones are the LAN mappings of a document: `lan` is one mapping or a list of them.
func lanZones(doc map[string]any) []map[string]any {
	var out []map[string]any
	switch l := doc["lan"].(type) {
	case map[string]any:
		out = append(out, l)
	case []any:
		for _, e := range l {
			if m := asMap(e); m != nil {
				out = append(out, m)
			}
		}
	}
	return out
}

func zoneName(z map[string]any, i int) string {
	if n, ok := z["name"].(string); ok && n != "" {
		return n
	}
	return fmt.Sprintf("lan %d", i+1)
}

// staticAddrs lists every address the document fixes besides DHCP ranges: this node's own addresses, the shared (VIP) addresses, the HA addresses, DHCP
// reservations, route next hops, the gateway and the BGP neighbours.
func staticAddrs(doc map[string]any) []staticAddr {
	var out []staticAddr
	add := func(v any, where string, own bool) {
		if a, ok := chkAddr(v); ok {
			out = append(out, staticAddr{a, where, own})
		}
	}
	if w := asMap(doc["wan"]); w != nil {
		add(w["address"], "the WAN address of this node", true)
		add(w["gateway"], "the WAN gateway", false)
	}
	for i, z := range lanZones(doc) {
		zn := zoneName(z, i)
		add(z["address"], "the address of this node in "+zn, true)
		if d := asMap(z["dhcp"]); d != nil {
			for _, r := range asList(d["reservations"]) {
				if rm := asMap(r); rm != nil {
					add(rm["ip"], "a DHCP reservation in "+zn, false)
				}
			}
		}
	}
	if ha := asMap(doc["ha"]); ha != nil {
		if hi := asMap(ha["interface"]); hi != nil {
			add(hi["address"], "the HA link address of this node", true)
		}
		add(ha["peer"], "the HA peer's address", false)
		add(ha["peer_lan"], "the peer's LAN address", false)
		if v := asMap(ha["vip"]); v != nil {
			add(v["wan"], "the shared WAN address (VIP)", true)
			add(v["lan"], "the shared LAN address (VIP)", true)
			for _, s := range asList(v["secondary"]) {
				add(s, "a shared address (VIP)", true)
			}
		}
	}
	for _, r := range asList(doc["routes"]) {
		if rm := asMap(r); rm != nil {
			add(rm["via"], "the next hop of a route", false)
			add(rm["gateway"], "the next hop of a route", false)
		}
	}
	if rt := asMap(doc["routing"]); rt != nil {
		if b := asMap(rt["bgp"]); b != nil {
			for _, n := range asList(b["neighbors"]) {
				if nm := asMap(n); nm != nil {
					add(nm["address"], "a BGP neighbour", false)
				}
			}
		}
	}
	return out
}

// parseRange reads `10.0.0.1 - 10.0.0.99`.
func parseRange(s string) (lo, hi netip.Addr, ok bool) {
	a, b, found := strings.Cut(s, "-")
	if !found {
		return lo, hi, false
	}
	lo, err1 := netip.ParseAddr(strings.TrimSpace(a))
	hi, err2 := netip.ParseAddr(strings.TrimSpace(b))
	if err1 != nil || err2 != nil || lo.Compare(hi) > 0 {
		return lo, hi, false
	}
	return lo, hi, true
}

// DHCPOverlap finds the DHCP ranges of a gateway.yml that contain an address which is static elsewhere in the same document: a BGP neighbour, a route's next
// hop, a reservation, an address of the node or a shared one (R-WEB-51 (a); the 10.76.2.11 case). A text that is not YAML gives no findings: the validator
// says that.
func DHCPOverlap(yamlText string) []Finding {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil || doc == nil {
		return nil
	}
	statics := staticAddrs(doc)
	var out []Finding
	for i, z := range lanZones(doc) {
		d := asMap(z["dhcp"])
		if d == nil {
			continue
		}
		if on, ok := d["enabled"].(bool); ok && !on {
			continue
		}
		rs, _ := d["range"].(string)
		lo, hi, ok := parseRange(rs)
		if !ok {
			continue
		}
		zn := zoneName(z, i)
		for _, st := range statics {
			if st.addr.Compare(lo) >= 0 && st.addr.Compare(hi) <= 0 {
				out = append(out, Finding{
					Kind: KindDHCPOverlap, Addr: st.addr.String(),
					Cause: fmt.Sprintf("the DHCP range %s of %s contains %s, which is %s: a client could be handed an address that is already taken", strings.TrimSpace(rs), zn, st.addr, st.where),
					Fix:   "shrink the range so that it stops short of the address, or move the address out of the range",
				})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out
}

// PlannedAddresses are the addresses a document would put on the node and its pair: the node's own, the shared ones and the HA link's. These are what
// AddressInUse pings (R-WEB-51 (b)). DHCP reservations and neighbours belong to other machines and are not pinged.
func PlannedAddresses(yamlText string) []netip.Addr {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil || doc == nil {
		return nil
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, st := range staticAddrs(doc) {
		if st.own && !seen[st.addr] {
			seen[st.addr] = true
			out = append(out, st.addr)
		}
	}
	return out
}

// Pinger asks whether an address answers. The real ones are a local `ping` through the apply Runner (the node target, RunnerPinger) and the probe over ssh of
// R-WEB-58 (built elsewhere). An error means the ping could not be sent at all.
type Pinger interface {
	Ping(addr netip.Addr) (answered bool, err error)
}

// RunnerPinger pings with `ping -c1 -W1` through an apply Runner, from the machine the Runner runs on.
type RunnerPinger struct {
	R       apply.Runner
	Timeout time.Duration // default 3 seconds
}

// Ping runs one echo request. Exit 0 answered, exit 1 no answer; a command that did not start or any other exit (no route, no permission) is an error.
func (p RunnerPinger) Ping(addr netip.Addr) (bool, error) {
	if p.R == nil {
		return false, fmt.Errorf("no way to run ping")
	}
	to := p.Timeout
	if to == 0 {
		to = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	bin := "ping"
	if addr.Is6() {
		bin = "ping6"
	}
	res := p.R.Run(ctx, apply.Cmd{Argv: []string{bin, "-c1", "-W1", addr.String()}})
	switch {
	case res.Err != nil:
		return false, res.Err
	case res.Code == 0:
		return true, nil
	case res.Code == 1:
		return false, nil
	}
	return false, fmt.Errorf("ping exited %d: %s", res.Code, strings.TrimSpace(res.Stderr))
}

// AddressInUse pings each address and reports those that answer (an error finding) and, once, a warning when the ping cannot be sent: no pinger, or a
// pinger that fails. A ping that cannot be sent is never a refusal (R-WEB-51).
func AddressInUse(addrs []netip.Addr, ping Pinger) []Finding {
	if len(addrs) == 0 {
		return nil
	}
	warn := func(why string) []Finding {
		return []Finding{{Kind: KindAddressInUse, Warning: true, Unchecked: true, Addr: addrs[0].String(),
			Cause: "the planned addresses could not be checked by ping (" + why + ")",
			Fix:   "check by hand from this machine that no other host answers on the planned addresses"}}
	}
	if ping == nil {
		return warn("no device to ping from")
	}
	var out []Finding
	for _, a := range addrs {
		ans, err := ping.Ping(a)
		if err != nil {
			return append(out, warn(err.Error())...)
		}
		if ans {
			out = append(out, Finding{Kind: KindAddressInUse, Addr: a.String(),
				Cause: "the address already answers a ping from this device: another host is using it",
				Fix:   "choose another address, or stop the host that has it"})
		}
	}
	return out
}

// Blocking is the findings that refuse: errors whose kind is not overridden.
func Blocking(fs []Finding, overridden func(kind string) bool) []Finding {
	var out []Finding
	for _, f := range fs {
		if !f.Warning && !overridden(f.Kind) {
			out = append(out, f)
		}
	}
	return out
}
