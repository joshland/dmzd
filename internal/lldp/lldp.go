// SPDX-License-Identifier: GPL-2.0-only

// Package lldp parses the neighbours that systemd-networkd reports (`networkctl lldp --json=short`, the primary source, Q-LINK-1 option C) or that
// `lldpctl -f json` (lldpd 1.0.x) reports, finds what changed between two readings, and renders them as the lines of the status view (R-LINK-11,
// R-LINK-12, R-LINK-13). It runs nothing and reads no file; `dmzctl status lldp` calls networkctl (R-LINK-15).
// Everything it returns is text from an unauthenticated frame: it is cleaned of control characters and bounded, and never used for a decision.
package lldp

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// maxText bounds each text field taken from a frame.
const maxText = 64

// VLAN is one VLAN a neighbour port reports.
type VLAN struct {
	ID   int
	PVID bool
	Name string
}

// Neighbour is one device seen on one interface.
type Neighbour struct {
	Iface       string
	Via         string // LLDP, CDPv2, ...
	Age         string
	SysName     string // empty when the neighbour sends none
	ChassisID   string
	ChassisType string
	Descr       string // system description
	PortID      string
	PortType    string
	PortDescr   string
	MgmtIPs     []string
	VLANs       []VLAN
	Caps        []string // the enabled system capabilities (networkd reports them; lldpctl input leaves it empty)
}

// lldpd emits a single item as an object and several as an array.
func asList(b json.RawMessage) []json.RawMessage {
	b = json.RawMessage(strings.TrimSpace(string(b)))
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	if b[0] == '[' {
		var l []json.RawMessage
		if json.Unmarshal(b, &l) != nil {
			return nil
		}
		return l
	}
	return []json.RawMessage{b}
}

func str(b json.RawMessage) string {
	var s string
	if json.Unmarshal(b, &s) == nil {
		return clean(s)
	}
	var n json.Number
	if json.Unmarshal(b, &n) == nil {
		return n.String()
	}
	return ""
}

func boolean(b json.RawMessage) bool {
	var v bool
	if json.Unmarshal(b, &v) == nil {
		return v
	}
	return strings.EqualFold(str(b), "true")
}

// clean drops control characters and bounds the length (the text is from a frame anyone on the segment can send).
func clean(s string) string {
	var sb strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || !unicode.IsPrint(r) {
			continue
		}
		if n >= maxText {
			sb.WriteString("...")
			break
		}
		sb.WriteRune(r)
		n++
	}
	return strings.TrimSpace(sb.String())
}

func obj(b json.RawMessage) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return m
}

func idPair(b json.RawMessage) (typ, val string) {
	m := obj(b)
	return str(m["type"]), str(m["value"])
}

// Parse reads the output of `lldpctl -f json`. An empty "lldp" object is no neighbours, not an error. Neighbours are sorted by interface, then chassis id,
// then port id. R-LINK-11.
func Parse(data []byte) ([]Neighbour, error) {
	var top struct {
		LLDP struct {
			Interface json.RawMessage `json:"interface"`
		} `json:"lldp"`
	}
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("lldp: not lldpctl json: %w", err)
	}
	var out []Neighbour
	for _, item := range asList(top.LLDP.Interface) {
		for name, body := range obj(item) {
			out = append(out, neighbour(clean(name), body))
		}
	}
	sortNeighbours(out)
	return out, nil
}

// capNames are the bits of the LLDP system capabilities TLV (IEEE 802.1AB), lowest bit first.
var capNames = []string{"other", "repeater", "bridge", "wlan-ap", "router", "phone", "docsis", "station", "c-vlan", "s-vlan", "tpmr"}

// capabilities names the set bits of an EnabledCapabilities value.
func capabilities(v uint64) []string {
	var out []string
	for i, n := range capNames {
		if v&(1<<uint(i)) != 0 {
			out = append(out, n)
		}
	}
	return out
}

// ParseNetworkctl reads the output of `networkctl lldp --json=short` (systemd 262): {"Neighbors": [{"InterfaceName": ..., "Neighbors": [{"ChassisID",
// "PortID", "PortDescription", "SystemName", "SystemDescription", "EnabledCapabilities", and the Raw* byte arrays}]}]}. No links or no neighbours is an
// empty result, not an error. networkd reports no VLANs, management addresses or age. Sorted as Parse. R-LINK-11.
func ParseNetworkctl(data []byte) ([]Neighbour, error) {
	var top struct {
		Neighbors []struct {
			InterfaceName string `json:"InterfaceName"`
			Neighbors     []struct {
				ChassisID           string  `json:"ChassisID"`
				PortID              string  `json:"PortID"`
				PortDescription     string  `json:"PortDescription"`
				SystemName          string  `json:"SystemName"`
				SystemDescription   string  `json:"SystemDescription"`
				EnabledCapabilities *uint64 `json:"EnabledCapabilities"`
			} `json:"Neighbors"`
		} `json:"Neighbors"`
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("lldp: not networkctl json: %w", err)
	}
	var out []Neighbour
	for _, l := range top.Neighbors {
		for _, n := range l.Neighbors {
			x := Neighbour{Iface: clean(l.InterfaceName), Via: "LLDP", SysName: clean(n.SystemName), ChassisID: clean(n.ChassisID), Descr: clean(n.SystemDescription),
				PortID: clean(n.PortID), PortDescr: clean(n.PortDescription)}
			if n.EnabledCapabilities != nil {
				x.Caps = capabilities(*n.EnabledCapabilities)
			}
			out = append(out, x)
		}
	}
	sortNeighbours(out)
	return out, nil
}

func sortNeighbours(out []Neighbour) {
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Iface != b.Iface {
			return a.Iface < b.Iface
		}
		if a.ChassisID != b.ChassisID {
			return a.ChassisID < b.ChassisID
		}
		return a.PortID < b.PortID
	})
}

func neighbour(iface string, body json.RawMessage) Neighbour {
	m := obj(body)
	n := Neighbour{Iface: iface, Via: str(m["via"]), Age: str(m["age"])}

	// chassis: {"<sysname>": {id, descr, mgmt-ip}} or, without a system name, {id, descr, mgmt-ip}.
	ch := obj(m["chassis"])
	if id, direct := ch["id"]; direct && isIDObject(id) {
		fillChassis(&n, ch)
	} else {
		for name, inner := range ch {
			n.SysName = clean(name)
			fillChassis(&n, obj(inner))
			break
		}
	}

	port := obj(m["port"])
	n.PortType, n.PortID = idPair(port["id"])
	n.PortDescr = str(port["descr"])

	for _, v := range asList(m["vlan"]) {
		vm := obj(v)
		id, err := strconv.Atoi(str(vm["vlan-id"]))
		if err != nil {
			continue
		}
		n.VLANs = append(n.VLANs, VLAN{ID: id, PVID: boolean(vm["pvid"]), Name: str(vm["name"])})
	}
	sort.SliceStable(n.VLANs, func(i, j int) bool { return n.VLANs[i].ID < n.VLANs[j].ID })
	return n
}

func isIDObject(b json.RawMessage) bool {
	_, ok := obj(b)["type"]
	return ok
}

func fillChassis(n *Neighbour, ch map[string]json.RawMessage) {
	n.ChassisType, n.ChassisID = idPair(ch["id"])
	n.Descr = str(ch["descr"])
	for _, ip := range asList(ch["mgmt-ip"]) {
		if s := str(ip); s != "" {
			n.MgmtIPs = append(n.MgmtIPs, s)
		}
	}
}

// ChangeKind names what changed for a neighbour between two readings.
type ChangeKind string

// The kinds of change Diff reports.
const (
	Added        ChangeKind = "added"
	Gone         ChangeKind = "gone"
	PortChanged  ChangeKind = "port_changed"
	VLANsChanged ChangeKind = "vlan_changed"
)

// Change is one difference between two readings.
type Change struct {
	Iface  string
	Kind   ChangeKind
	Before string // the old port or VLAN list; empty for Added
	After  string // the new one; empty for Gone
	Name   string // the neighbour's name, else its chassis id
}

func (n Neighbour) key() string { return n.Iface + "\x00" + n.ChassisID }

func (n Neighbour) label() string {
	if n.SysName != "" {
		return n.SysName
	}
	return n.ChassisID
}

func vlanList(v []VLAN) string {
	if len(v) == 0 {
		return "none"
	}
	s := make([]string, len(v))
	for i, x := range v {
		s[i] = strconv.Itoa(x.ID)
		if x.PVID {
			s[i] += "*"
		}
	}
	return strings.Join(s, ",")
}

// Diff compares an earlier reading with a later one. A neighbour is the pair (interface, chassis id): a cable moved to another switch is Gone plus Added,
// the same switch on another port is PortChanged. Changes are sorted by interface, then kind. R-LINK-12.
func Diff(before, after []Neighbour) []Change {
	old := map[string]Neighbour{}
	for _, n := range before {
		old[n.key()] = n
	}
	cur := map[string]Neighbour{}
	for _, n := range after {
		cur[n.key()] = n
	}
	var out []Change
	for k, n := range cur {
		o, ok := old[k]
		if !ok {
			out = append(out, Change{Iface: n.Iface, Kind: Added, After: n.PortID, Name: n.label()})
			continue
		}
		if o.PortID != n.PortID {
			out = append(out, Change{Iface: n.Iface, Kind: PortChanged, Before: o.PortID, After: n.PortID, Name: n.label()})
		}
		if vlanList(o.VLANs) != vlanList(n.VLANs) {
			out = append(out, Change{Iface: n.Iface, Kind: VLANsChanged, Before: vlanList(o.VLANs), After: vlanList(n.VLANs), Name: n.label()})
		}
	}
	for k, o := range old {
		if _, ok := cur[k]; !ok {
			out = append(out, Change{Iface: o.Iface, Kind: Gone, Before: o.PortID, Name: o.label()})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Iface != b.Iface {
			return a.Iface < b.Iface
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Name < b.Name
	})
	return out
}

// Lines renders the neighbours as the lines of the status view, one per neighbour, in the order of links (the NICs dmzd names) and then any other
// interface. A link in links without a neighbour is shown as "no neighbour". R-LINK-13.
func Lines(ns []Neighbour, links []string) []string {
	by := map[string][]Neighbour{}
	for _, n := range ns {
		by[n.Iface] = append(by[n.Iface], n)
	}
	order := append([]string(nil), links...)
	seen := map[string]bool{}
	for _, l := range links {
		seen[l] = true
	}
	var extra []string
	for i := range by {
		if !seen[i] {
			extra = append(extra, i)
		}
	}
	sort.Strings(extra)
	order = append(order, extra...)

	var out []string
	for _, iface := range order {
		list := by[iface]
		if len(list) == 0 {
			out = append(out, fmt.Sprintf("%-8s no neighbour", iface))
			continue
		}
		for _, n := range list {
			out = append(out, line(n))
		}
	}
	return out
}

func line(n Neighbour) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%-8s %s port %s", n.Iface, n.label(), n.PortID)
	if n.PortDescr != "" && n.PortDescr != n.PortID {
		fmt.Fprintf(&sb, " (%s)", n.PortDescr)
	}
	if len(n.VLANs) > 0 {
		fmt.Fprintf(&sb, " vlan %s", vlanList(n.VLANs))
	}
	if len(n.MgmtIPs) > 0 {
		fmt.Fprintf(&sb, " mgmt %s", strings.Join(n.MgmtIPs, ","))
	}
	if len(n.Caps) > 0 {
		fmt.Fprintf(&sb, " caps %s", strings.Join(n.Caps, ","))
	}
	if n.Age != "" {
		fmt.Fprintf(&sb, " age %s", n.Age)
	}
	return sb.String()
}
