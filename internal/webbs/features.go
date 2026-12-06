// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"fmt"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Feature boxes (R-WEB-67, Q-WEB-12): one box per feature, each the owner of some keys of the unified document, each coloured by Boxes (R-WEB-68).

// The four colours of a box (R-WEB-68).
const (
	Grey   = "grey"
	Green  = "green"
	Yellow = "yellow"
	Red    = "red"
)

// The HA modes the HA box is named by (R-WEB-69). HAUnset is the grey "HA" before a mode is chosen.
const (
	HAUnset      = ""
	HAStandalone = "Standalone"
	HAShared     = "Shared-HA"
	HAVIP        = "VIP-HA"
	HASplit      = "Split-HA"
)

// HAModes are the modes offered, in order; Split-HA is offered and refused as not built (R-WEB-69).
var HAModes = []string{HAStandalone, HAShared, HAVIP, HASplit}

// Feature is one box: its id (the link /feature/<id>), its title and the keys it owns (R-WEB-67's table), as dotted paths of the unified document.
type Feature struct {
	ID, Title string
	Keys      []string
}

// Features are the boxes in their order (R-WEB-67).
var Features = []Feature{
	{"zones", "Zones", []string{"lan", "wan", "links", "firewall.zones", "firewall.between_zones", "firewall.lan_to_wan", "firewall.lan_to_local", "firewall.wan_to_local"}},
	{"ha", "HA", []string{"ha"}},
	{"vip", "VIP", []string{"ha.vip"}},
	{"routing", "Routing", []string{"routes", "routing", "bird"}},
	{"vpn", "VPN", []string{"vpn", "ipsec"}},
	{"dns", "DNS", []string{"dns", "lan.dns", "lan.domain"}},
	{"dhcp", "DHCP", []string{"lan.dhcp"}},
	{"nat", "NAT", []string{"firewall.port_forwards", "firewall.inbound", "firewall.nat"}},
	{"snat", "SNAT", []string{"firewall.snat"}},
	{"time", "Time", []string{"time", "lan.ntp"}},
	{"management", "Management", []string{"hostname", "admin", "api", "firewall.local_ports", "firewall.hold_ssh", "firewall.hold_strict"}},
	{"tunnels6", "IPv6 tunnels", []string{"wan.ipv6.tunnel"}},
	{"ddns", "DynDNS", []string{"ddns"}},
	{"loki", "Loki", []string{"logging"}},
	{"prometheus", "Prometheus", []string{"api"}},
	{"acme", "Let's Encrypt", nil},
}

// Note is one open item with the key path it is about: a check's finding (R-WEB-51), an import line still to review or for later (R-WEB-49), a conflict (R-WEB-48).
type Note struct {
	Path, Text string
}

// BoxInput is everything a box's colour depends on (R-WEB-68: no other input).
type BoxInput struct {
	Doc         any      // the unified document (gateway.yml shape)
	Errors      []string // the validator's errors, "path: text"
	Warnings    []Note   // checks that warn
	Open        []Note   // import lines to review or for later
	Conflicts   []Note   // open conflicts between the device and the import
	Workstation bool     // R-WEB-70: a zone has no NIC on the workstation
	HAMode      string   // the mode chosen in the session; HAUnset: none yet (DocHAMode names it for a document that says)
	Imported    any      // the converted import the session holds, nil without one (R-WEB-67: each box says whether the import filled it)
}

// Box is one feature box as the page shows it.
type Box struct {
	Feature
	Name   string // the title, or for HA its mode (R-WEB-69)
	Colour string
	Reason string
	Items  []string // the errors, warnings and open lines behind the colour
	// FromImport is true when the import holds a key this box owns (R-WEB-67: the import fills the editors and marks what it filled).
	FromImport bool
}

// DocHAMode names the HA mode a document states (R-WEB-69): Shared-HA with ha.wan.shared, VIP-HA with ha.enabled, else HAUnset (a document does not say Standalone).
func DocHAMode(doc any) string {
	if !truthy(at(doc, "ha.enabled")) {
		return HAUnset
	}
	if truthy(at(doc, "ha.wan.shared")) {
		return HAShared
	}
	return HAVIP
}

// Boxes computes every box (R-WEB-68). It is pure: the same input gives the same boxes.
func Boxes(in BoxInput) []Box {
	byBox := map[string][]string{}
	add := func(path, text string) {
		for _, id := range owners(path) {
			byBox[id] = append(byBox[id], text)
		}
	}
	unbound := 0
	for _, e := range in.Errors {
		if unboundZone(e) { // R-WEB-70: a zone without its NIC is not refused, it is still to bind (and nothing to do on the workstation)
			unbound++
			continue
		}
		path, _, _ := strings.Cut(e, ": ")
		add(path, e)
	}
	conflicts := map[string]bool{}
	for _, c := range in.Conflicts {
		for _, id := range owners(c.Path) {
			conflicts[id] = true
		}
		add(c.Path, "conflict: "+c.Text)
	}
	soft := map[string][]string{}
	for _, n := range append(append([]Note(nil), in.Warnings...), in.Open...) {
		for _, id := range owners(n.Path) {
			soft[id] = append(soft[id], n.Text)
		}
	}
	filled := map[string]bool{}
	importLeaves(in.Imported, "", func(path string) {
		for _, id := range owners(path) {
			filled[id] = true
		}
	})
	out := make([]Box, 0, len(Features))
	for _, f := range Features {
		b := Box{Feature: f, Name: f.Title, FromImport: filled[f.ID]}
		if f.ID == "ha" && in.HAMode != HAUnset {
			b.Name = in.HAMode
		}
		on, why := enabled(f.ID, in)
		hard := byBox[f.ID]
		switch {
		case !on && len(hard) == 0:
			b.Colour, b.Reason = Grey, why
		case len(hard) > 0:
			b.Colour, b.Items = Red, hard
			b.Reason = count(len(hard), "problem")
			if conflicts[f.ID] {
				b.Reason = "a conflict with the device is open"
			}
		case len(soft[f.ID]) > 0:
			b.Colour, b.Items, b.Reason = Yellow, soft[f.ID], "valid; "+count(len(soft[f.ID]), "item")+" to look at"
		case f.ID == "zones" && unbound > 0 && !in.Workstation:
			b.Colour, b.Reason = Yellow, count(unbound, "zone")+" without a NIC: bind them below"
		default:
			if r := partial(f.ID, in); r != "" {
				b.Colour, b.Reason = Yellow, r
			} else {
				b.Colour, b.Reason = Green, "valid"
			}
		}
		out = append(out, b)
	}
	return out
}

// Unowned are the validator errors no box owns (R-WEB-68: shown on the review, colouring no box).
func Unowned(errs []string) []string {
	var out []string
	for _, e := range errs {
		if unboundZone(e) {
			continue
		}
		path, _, _ := strings.Cut(e, ": ")
		if len(owners(path)) == 0 {
			out = append(out, e)
		}
	}
	return out
}

// unboundZone is the validator's "no NIC" error of a zone or the WAN (wan.match, lan.match, lan[1].match: required).
func unboundZone(e string) bool {
	path, text, _ := strings.Cut(e, ": ")
	return strings.HasPrefix(text, "required") && (normPath(path) == "wan.match" || normPath(path) == "lan.match")
}

// owners are the boxes that own a key path: the boxes whose key is the longest prefix of it (lan.dhcp.range is DHCP's, not Zones').
func owners(path string) []string {
	p := normPath(path)
	best, ids := 0, []string(nil)
	for _, f := range Features {
		for _, k := range f.Keys {
			if p != k && !strings.HasPrefix(p, k+".") {
				continue
			}
			switch n := len(k); {
			case n > best:
				best, ids = n, []string{f.ID}
			case n == best:
				ids = append(ids, f.ID)
			}
		}
	}
	return ids
}

// lanKeys are the keys of a LAN entry: a path segment after lan that is not one of them is a zone's name (lan.guest.dhcp) and is dropped.
var lanKeys = map[string]bool{"match": true, "link": true, "name": true, "mode": true, "address": true, "domain": true, "dhcp": true, "dns": true,
	"secondary": true, "to_wan": true, "to_local": true, "ipv6": true, "ntp": true, "remote_networks": true, "lldp": true}

// normPath turns a validator or conflict path into dotted keys: list indices and zone names are dropped (lan[1].dhcp.range, lan.guest.dhcp -> lan.dhcp.range, lan.dhcp).
func normPath(path string) string {
	var segs []string
	for _, s := range strings.Split(path, ".") {
		if i := strings.IndexByte(s, '['); i >= 0 {
			s = s[:i]
		}
		if s == "" {
			continue
		}
		if len(segs) == 1 && segs[0] == "lan" && !lanKeys[s] {
			continue
		}
		segs = append(segs, s)
	}
	return strings.Join(segs, ".")
}

// enabled says whether a feature is on for this document and mode, and when it is not, why (the grey box's reason).
func enabled(id string, in BoxInput) (bool, string) {
	d := in.Doc
	switch id {
	case "zones":
		return true, ""
	case "ha":
		if in.HAMode == HAUnset {
			return false, "choose a mode"
		}
		return true, ""
	case "vip":
		switch in.HAMode {
		case HAUnset, HAStandalone:
			return false, "does not apply without a pair"
		}
		return true, ""
	case "routing":
		return present(d, "routes") || present(d, "routing") || present(d, "bird"), "no static routes and no BGP"
	case "dns":
		if present(d, "dns") {
			return true, ""
		}
		for _, z := range zones(d) {
			if present(z, "dns") || present(z, "domain") {
				return true, ""
			}
		}
		return false, "off"
	case "dhcp":
		for _, z := range zones(d) {
			if present(z, "dhcp") && at(z, "dhcp.enabled") != false {
				return true, ""
			}
		}
		return false, "no zone serves DHCP"
	case "nat":
		return present(d, "firewall.port_forwards") || present(d, "firewall.inbound") || present(d, "firewall.nat"), "no port forwards"
	case "vpn":
		return present(d, "vpn") || present(d, "ipsec"), "no tunnels"
	case "snat":
		return present(d, "firewall.snat"), "no source NAT rules"
	case "time":
		return present(d, "time"), "the distribution's default"
	case "management":
		return present(d, "admin") || present(d, "api") || present(d, "firewall.local_ports"), "ssh from the LAN only (the default)"
	case "tunnels6":
		return present(d, "wan.ipv6.tunnel") && at(d, "wan.ipv6.tunnel.enabled") != false, "no tunnel"
	case "ddns":
		return present(d, "ddns"), "off"
	case "loki":
		return present(d, "logging.ship.loki"), "logs stay on the box"
	case "prometheus":
		return present(d, "api.listen"), "needs the API listener"
	case "acme":
		return false, "not built"
	}
	return false, "unknown feature"
}

// partial is a reason a valid, enabled feature is still yellow (R-WEB-68), or "".
func partial(id string, in BoxInput) string {
	switch id {
	case "zones":
		zs := zones(in.Doc)
		if len(zs) == 0 {
			return "no zone yet"
		}
		if !in.Workstation { // R-WEB-70: on the device every zone has a NIC
			for _, z := range zs {
				if !present(z, "match") && !present(z, "link") {
					name, _ := at(z, "name").(string)
					if name == "" {
						name = "the LAN"
					}
					return "zone " + name + " has no NIC"
				}
			}
		}
	case "vip":
		if !present(in.Doc, "ha.vip") {
			return "no shared address yet"
		}
	}
	return ""
}

// zones are the LAN entries: lan as one mapping or as a list.
func zones(doc any) []any {
	switch v := at(doc, "lan").(type) {
	case *config.Map:
		return []any{v}
	case []any:
		return v
	}
	return nil
}

// at reads a dotted path of mappings; nil when any part is absent.
func at(doc any, path string) any {
	v := doc
	for _, k := range strings.Split(path, ".") {
		m, ok := v.(*config.Map)
		if !ok {
			return nil
		}
		v, _ = m.Get(k)
	}
	return v
}

// present is true when the path exists with a value that is not null, empty or false.
func present(doc any, path string) bool {
	switch v := at(doc, path).(type) {
	case nil:
		return false
	case bool:
		return v
	case []any:
		return len(v) > 0
	case *config.Map:
		return v.Len() > 0
	case string:
		return v != ""
	}
	return true
}

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return strconv.Itoa(n) + " " + what + "s"
}

func truthy(v any) bool { b, _ := v.(bool); return b }

// importLeaves calls fn with the path of every scalar in doc ("lan[0].dhcp.range"); an empty mapping or list is a leaf of its own.
func importLeaves(doc any, path string, fn func(string)) {
	join := func(k string) string {
		if path == "" {
			return k
		}
		return path + "." + k
	}
	switch v := doc.(type) {
	case nil:
	case *config.Map:
		if v.Len() == 0 {
			fn(path)
		}
		for _, k := range v.Keys() {
			x, _ := v.Get(k)
			importLeaves(x, join(fmt.Sprint(k)), fn)
		}
	case []any:
		if len(v) == 0 {
			fn(path)
		}
		for i, x := range v {
			importLeaves(x, path+"["+strconv.Itoa(i)+"]", fn)
		}
	default:
		if path != "" {
			fn(path)
		}
	}
}
