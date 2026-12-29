// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// safeName is what an interface name must look like to be written into the rollback script. The section is generated from `ip` output and run as root,
// so anything that is not plainly a name or an address is skipped, never quoted (R-CLI-64).
var safeName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

type liveNIC struct {
	Ifname   string `json:"ifname"`
	LinkType string `json:"link_type"`
	Address  string `json:"address"`
	// Link is the lower device of a stacked one (a VLAN's parent: `eth0.450` has link `eth0`); a physical NIC has none
	Link     string `json:"link"`
	AddrInfo []struct {
		Family    string `json:"family"`
		Local     string `json:"local"`
		Prefixlen int    `json:"prefixlen"`
		Scope     string `json:"scope"`
		Dynamic   bool   `json:"dynamic"`
	} `json:"addr_info"`
}

type liveRoute struct {
	Dst      string `json:"dst"`
	Gateway  string `json:"gateway"`
	Dev      string `json:"dev"`
	Protocol string `json:"protocol"`
}

// proto is the route's protocol. `ip -j route` leaves the key out for protocol boot, the kernel's default for a route added with `ip route add` and no
// `proto` (report-106: rig 1b's default route, added that way, was neither saved nor restored nor checked by the rollback).
func (r liveRoute) proto() string {
	if r.Protocol == "" {
		return "boot"
	}
	return r.Protocol
}

// liveRestore is the part of the rollback script that puts the box's own static addresses and routes back (R-CLI-64, report-39: a stopped networkd leaves the
// addresses it set, and a box without a network manager would keep the migrated ones). addrJSON, routes4 and routes6 are the outputs of `ip -j addr show`,
// `ip -j route show` and `ip -6 -j route show`, taken before the takeover changes anything.
//
// Only physical NICs are touched (loopback and virtual interfaces are not), and only those without a dynamic address: a NIC whose address came from DHCP is
// left to its client. Each NIC is guarded by an existence test, so a renamed or missing one is skipped. Kernel and dhcp routes are not restored: the first
// follow the address, the second the lease. The section ends with the script's exit status: 0 only when every command worked.
func liveRestore(addrJSON, routes4, routes6 string) string {
	var b strings.Builder
	b.WriteString("\n# R-CLI-64: the addresses and routes this box had before the takeover (static ones of its physical NICs).\nRC=0\n")
	var nics []liveNIC
	if err := json.Unmarshal([]byte(addrJSON), &nics); err != nil {
		nics = nil
	}
	restored := map[string]bool{}
	for _, n := range nics {
		if n.LinkType != "ether" || virtual.MatchString(n.Ifname) || n.Address == "" || !safeName.MatchString(n.Ifname) {
			continue
		}
		v4, v6, dyn4, dyn6 := familyAddrs(n)
		for _, f := range []struct {
			flag  string
			adds  []string
			dyn   bool
			extra string
		}{{"-4", v4, dyn4, ""}, {"-6", v6, dyn6, "6"}} {
			if f.dyn || (len(f.adds) == 0 && (dyn4 || dyn6)) {
				continue // a family with a DHCP or SLAAC address is left to its client, and so is an empty family of such a NIC; an empty family of a
				// static NIC is flushed (the takeover's addresses go)
			}
			restored[n.Ifname+f.extra] = true
			// the link up first: an ifdown on the way back (ifupdown's units restarted, R-CLI-68) can leave it down, and a route via a down link is refused
			fmt.Fprintf(&b, "if [ -d /sys/class/net/%s ]; then\n  ip link set dev %s up || RC=1\n  ip %s addr flush dev %s scope global || RC=1\n", n.Ifname, n.Ifname, f.flag, n.Ifname)
			for _, a := range f.adds {
				fmt.Fprintf(&b, "  ip addr replace %s dev %s || RC=1\n", a, n.Ifname) // replace: ifup may have put it back already (R-CLI-68)
			}
			b.WriteString("fi\n")
		}
	}
	for _, r := range []struct{ prefix, js, fam string }{{"ip", routes4, ""}, {"ip -6", routes6, "6"}} {
		var rs []liveRoute
		if json.Unmarshal([]byte(r.js), &rs) != nil {
			continue
		}
		for _, rt := range rs {
			if (rt.proto() != "static" && rt.proto() != "boot") || !restored[rt.Dev+r.fam] {
				continue
			}
			dst := "default"
			if rt.Dst != "default" {
				p, err := netip.ParsePrefix(rt.Dst)
				if err != nil {
					continue
				}
				dst = p.String()
			}
			gw, err := netip.ParseAddr(rt.Gateway)
			if err != nil {
				continue
			}
			fmt.Fprintf(&b, "[ -d /sys/class/net/%s ] && %s route replace %s via %s dev %s || RC=1\n", rt.Dev, r.prefix, dst, gw, rt.Dev)
		}
	}
	b.WriteString("if [ \"$RC\" = 0 ]; then logger -t dmzctl \"host rollback: previous addresses and routes restored\"; else logger -t dmzctl \"host rollback: addresses or routes not fully restored\"; fi\nexit $RC\n")
	return b.String()
}

// familyAddrs splits a NIC's global addresses by family and says, per family, whether one of them is dynamic (DHCP, SLAAC). The two families are judged
// apart (report-44: a static IPv4 address next to a SLAAC IPv6 address made the whole NIC count as dynamic, so the rollback neither restored nor checked
// the static address and the default route; rig 1b lost its default gateway).
func familyAddrs(n liveNIC) (v4, v6 []string, dyn4, dyn6 bool) {
	for _, ai := range n.AddrInfo {
		if ai.Family != "inet" && ai.Family != "inet6" {
			continue
		}
		if ai.Dynamic {
			if ai.Family == "inet" {
				dyn4 = true
			} else {
				dyn6 = true
			}
		}
		if ai.Scope != "global" {
			continue
		}
		ip, err := netip.ParseAddr(ai.Local)
		if err != nil {
			continue
		}
		a := netip.PrefixFrom(ip, ai.Prefixlen).String()
		if ai.Family == "inet" {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	return v4, v6, dyn4, dyn6
}

var safeMAC = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

// renameBack is the part of the rollback script that gives every physical NIC its name from before the takeover (Q-CLI-18: `dmzctl takeover` always
// renames, `wan0`, `lan0`). It runs after dmzd's .link files are removed and before the previous network manager comes back: that manager's
// configuration (a networkd .network or a NetworkManager profile matched by name), its DHCP client and the address restore of R-CLI-64 all name the old
// interface, so a NIC left as `wan0` would stay without its network until a reboot. The NIC is found by its MAC; a name already taken is left alone.
// report-180: a VLAN device carries its parent's MAC, so a VLAN is never renamed back (networkd makes it again) and the search by MAC looks only at
// devices with hardware behind them (`/sys/class/net/<name>/device`): without that, the loops for eth0.100 and eth0.200 renamed the NIC itself.
func renameBack(addrJSON string) string {
	var nics []liveNIC
	if json.Unmarshal([]byte(addrJSON), &nics) != nil {
		return ""
	}
	var b strings.Builder
	for _, n := range nics {
		mac := strings.ToLower(n.Address)
		if n.LinkType != "ether" || n.Link != "" || virtual.MatchString(n.Ifname) || !safeName.MatchString(n.Ifname) || !safeMAC.MatchString(mac) {
			continue
		}
		if b.Len() == 0 {
			b.WriteString("# Q-CLI-18: the NICs get their names from before the takeover back (found by MAC), before the network manager returns.\n")
		}
		fmt.Fprintf(&b, "for d in /sys/class/net/*; do\n  [ -e \"$d/device\" ] || continue\n  [ \"$(cat \"$d/address\" 2>/dev/null)\" = %s ] || continue\n  cur=${d##*/}\n"+
			"  if [ \"$cur\" != %s ] && [ ! -e /sys/class/net/%s ]; then ip link set dev \"$cur\" down; ip link set dev \"$cur\" name %s; ip link set dev %s up; fi\n  break\ndone\n",
			mac, n.Ifname, n.Ifname, n.Ifname, n.Ifname)
	}
	return b.String()
}

// linkNames is every interface name in `ip -j addr show` output: the links that existed before the takeover (report-180, dropNewLinks). An
// unparsable text gives an empty, non-nil list, so the rollback deletes every device dmzd's .netdev files made.
func linkNames(addrJSON string) []string {
	var nics []struct {
		Ifname string `json:"ifname"`
	}
	out := []string{}
	if json.Unmarshal([]byte(addrJSON), &nics) != nil {
		return out
	}
	for _, n := range nics {
		out = append(out, n.Ifname)
	}
	return out
}
