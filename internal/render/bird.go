// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// BIRD 3 (spec 09, R-BIRD-*): the dmz-owned include with a BGP session per VPN peer with routing bird, an example main config, and HA gating.

const (
	birdInclude = paths.BirdVPNInclude
	birdExample = "/etc/bird/dmz-example.conf"
	// BirdGateScript is the script keepalived's notify runs after the VRRP state changes.
	BirdGateScript = "/usr/lib/dmz/ha/bird-gate.sh"
	birdDropin     = "/etc/systemd/system/bird.service.d/dmz-ha.conf"
)

func init() { Register("bird", renderBird) }

var birdIdentRe = regexp.MustCompile(`[^A-Za-z0-9_]`)

// birdIdent: BIRD symbols allow [A-Za-z0-9_] only.
func birdIdent(name string) string { return birdIdentRe.ReplaceAllString(name, "_") }

func birdPrefixSet(nets []string, plus bool) string {
	suffix := ""
	if plus {
		suffix = "+"
	}
	out := make([]string, len(nets))
	for i, n := range nets {
		out[i] = n + suffix
	}
	return strings.Join(out, ", ")
}

func birdIncludeConf(m *model.Model) string {
	out := []string{"# dmzd from /etc/dmz/gateway.yml - do not edit.",
		`# Include from the main config:  include "/etc/bird/dmz-vpn.conf";`,
		"# Protocols named dmz_* are the ones gated by HA state."}
	type tp struct {
		t *model.Tunnel
		p *model.Peer
	}
	var peers []tp
	for _, t := range m.Tunnels() {
		for _, p := range t.Peers {
			if p.Routing == "bird" {
				peers = append(peers, tp{t, p})
			}
		}
	}
	if len(peers) == 0 {
		out = append(out, "# (no VPN peers use routing: bird)")
		return strings.Join(out, "\n") + "\n"
	}
	var lanNets []string
	for _, n := range m.LanNetworks() {
		lanNets = append(lanNets, n.String())
	}
	out = append(out, "", "# Every site import refuses martians and this box's own networks before it looks at the declared prefixes (R-BGP-11).")
	out = append(out, birdGuardDefines(m, "VPN")...)
	out = append(out, "", "# Announce only the LAN networks to VPN sites.",
		"filter dmz_out_lan {", "    if net ~ [ "+birdPrefixSet(lanNets, false)+" ] then accept;", "    reject;", "}")
	for _, e := range peers {
		t, p := e.t, e.p
		n := birdIdent(p.Name)
		var pre []string
		for _, x := range p.Prefixes {
			pre = append(pre, x.String())
		}
		ip, asn := "", ""
		if p.IP != nil {
			ip = p.IP.String()
		}
		if p.BgpASN != nil {
			asn = strconv.FormatInt(*p.BgpASN, 10)
		}
		local := ""
		if m.Bird.LocalASN != nil {
			local = strconv.FormatInt(*m.Bird.LocalASN, 10)
		}
		out = append(out,
			"",
			"# site "+p.Name+" via tunnel "+t.Name+": accept only its declared prefixes",
			"filter dmz_in_"+n+" {",
		)
		out = append(out, birdImportGuards(m, "VPN", true)...) // the default route is declared by a remote prefix of 0.0.0.0/0, so the explicit reject is not rendered
		out = append(out,
			"    if net ~ [ "+birdPrefixSet(pre, true)+" ] then accept;",
			"    reject;",
			"}",
			"protocol bgp dmz_"+n+" {",
			`    description "dmz site `+p.Name+`";`,
			"    local "+p.BgpSource.String()+" as "+local+";",
			"    neighbor "+ip+" as "+asn+";",
			"    multihop 2;",
		)
		if m.Ha != nil {
			out = append(out, "    disabled yes;   # enabled on the VRRP MASTER by /usr/lib/dmz/ha")
		}
		out = append(out, "    ipv4 {", "        import filter dmz_in_"+n+";", "        "+birdImportLimit(p.BgpMaxPrefixes), "        export filter dmz_out_lan;", "    };", "}")
	}
	return strings.Join(out, "\n") + "\n"
}

// R-BGP-4: a starting point dmzd never uses
func birdExampleConf(m *model.Model) string {
	mainFile, routerID, routingInclude := "/etc/bird/bird.conf", netip.Addr{}, ""
	if m.Routing != nil {
		routerID = m.Routing.RouterID // the bird section's router id wins when both exist (validated equal)
		routingInclude = "include \"" + birdRouting + "\";\n\n"
	}
	if m.Bird != nil {
		mainFile, routerID = m.Bird.ConfigFile, m.Bird.RouterID
	}
	return `# Starting point for the operator-owned main BIRD config. dmzd does NOT use
# this file; copy it to ` + mainFile + ` and adapt it.
log syslog all;
router id ` + routerID.String() + `;

protocol device {
}

# connected LAN networks, so the dmz_out_lan filter has something to announce
protocol direct lan_direct {
    ipv4;
    interface "` + m.Lan0().Name + `";
}

# install learned routes; import kernel routes so BGP next hops behind the VPN
# namespace veth resolve recursively
protocol kernel {
    ipv4 {
        import all;
        export where source = RTS_BGP;
    };
}

` + routingInclude + `include "` + birdInclude + `";
`
}

// birdNative is the path of BIRD's main configuration when dmzd owns it: `routing:` without a `bird:` block (R-RTG-11). The apply links /etc/bird.conf to it, as it does to
// `bird.config_file`.
const birdNative = "/etc/bird/dmz-bird.conf"

// birdNativeConf is BIRD's main configuration for a box that uses `routing:` and has no `bird:` block (owner, 2026-11-16: "bird should be native but not required for
// operation"): the router id, the device and connected-network protocols, the kernel protocol that installs what BGP and OSPF learn, and the two files dmzd renders. An operator
// who wants their own main configuration uses the `bird:` block and `config_file`, and dmzd leaves it alone.
func birdNativeConf(m *model.Model) string {
	var ifs []string
	for _, l := range m.Lans {
		ifs = append(ifs, fmt.Sprintf("    interface %q;", l.Name))
	}
	export := "RTS_BGP, RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2"
	out := []string{
		"# Generated by dmzd from /etc/dmz/gateway.yml - do not edit. BIRD's main configuration while `routing:` is used without a `bird:` block (R-RTG-11);",
		"# to run your own, add a `bird:` block with `config_file` and dmzd leaves the main configuration to you.",
		"log syslog all;",
		"router id " + m.Routing.RouterID.String() + ";",
		"",
		"protocol device {",
		"}",
		"",
		"# the connected LAN networks (redistribute: [connected], OSPF stub networks)",
		"protocol direct dmz_direct {",
		"    ipv4;",
	}
	out = append(out, ifs...)
	out = append(out, "}", "",
		"# what BGP and OSPF learn goes to the kernel; the kernel's own routes are imported so next hops behind the VPN namespaces resolve",
		"protocol kernel dmz_kernel {", "    ipv4 {", "        import all;", "        export where source ~ [ "+export+" ];", "    };", "}")
	if m.Routing.OSPF != nil && m.Routing.OSPF.Version == 3 {
		out = append(out, "", "protocol kernel dmz_kernel6 {", "    ipv6 {", "        import all;", "        export where source ~ [ "+export+" ];", "    };", "}")
	}
	out = append(out, "", `include "`+birdRouting+`";`, "", `include "`+birdInclude+`";`)
	return strings.Join(out, "\n") + "\n"
}

// birdGateRole is added to the gate when BGP runs under HA (R-RTG-8): the role file BIRD includes follows the VRRP state, then BIRD reloads its
// configuration (a reload keeps every session). The write is atomic.
const birdGateRole = `umask 022   # keepalived's umask would leave the file unreadable by BIRD's own user (rig run 503)
STANDBY=true; [ "$STATE" = MASTER ] && STANDBY=false
printf 'define DMZ_STANDBY = %s;\n' "$STANDBY" > ` + birdRole + `.new && mv ` + birdRole + `.new ` + birdRole + `
logger -t dmz-bird-gate "role file: DMZ_STANDBY=$STANDBY (VRRP state $STATE)"
birdc configure 2>&1 | logger -t dmz-bird-gate
`

const birdGate = `#!/bin/sh
# dmzd. Enable the dmz_* BIRD protocols on the VRRP MASTER,
# disable them elsewhere (state file written by notify.sh).
STATE="$(cat ` + paths.HAStateFile + ` 2>/dev/null || echo BACKUP)"
if [ "$STATE" = MASTER ]; then CMD=enable; else CMD=disable; fi
birdc "$CMD" "dmz_*" >/dev/null 2>&1 || true
exit 0
`

// birdGateDropin: "+" runs the gate with full privileges, outside bird.service's sandbox and user: the gate rewrites /etc/bird/dmz-role.conf (R-RTG-8), and
// bird.service keeps /etc read-only (rig run 917, report-71). "-" still ignores its exit status.
const birdGateDropin = `[Service]
# re-apply HA gating after (re)start and reload; dmz_* protocols are ` + "`disabled yes`" + `
ExecStartPost=-+` + BirdGateScript + `
ExecReload=-+` + BirdGateScript + `
`

// renderBird: R-BIRD-*; bird itself is the operator's, never stopped by us.
func renderBird(m *model.Model, p *plan.Plan) {
	if m.V2 {
		p.Own(birdRouting) // a v2 document owns it, so removing `routing:` removes the file; v1 plans (the goldens) are unchanged (R-RTG-2)
	}
	if !m.UsesBird() && m.Routing == nil {
		p.Own(birdInclude, birdExample, birdDropin)
		return
	}
	p.AddPackage("bird")
	p.Own(birdInclude, birdExample, birdDropin)
	inc := birdIncludeConf(m)
	incOpts := []plan.FileOption{plan.Component("bird"), plan.Notify("reload bird")}
	if strings.Contains(inc, "\nprotocol ") { // R-BGP-3: BIRD refuses a file without a protocol, so an include that holds none is not validated on its own
		incOpts = append(incOpts, plan.Validate("bird -p -c %s"))
	}
	p.AddFile(birdInclude, inc, incOpts...)
	native := m.Routing != nil && m.Bird == nil
	if native {
		p.Own(birdNative)
	} else {
		p.AddFile(birdExample, birdExampleConf(m), plan.Component("bird"))
	}
	if m.Ha != nil && m.Routing != nil && m.Routing.BGP != nil { // R-RTG-8: before the routing file, which includes it (validation reads it)
		role := "false"
		if m.Ha.Role != "primary" {
			role = "true"
		}
		p.Own(birdRole)
		p.AddFile(birdRole, "define DMZ_STANDBY = "+role+";\n", plan.Component("bird"), plan.Notify("reload bird"), plan.CreateOnly()) // R-RTG-8: the gate owns the content, the apply seeds it
	}
	if m.Routing != nil {
		p.AddFile(birdRouting, birdRoutingConf(m), plan.Component("bird"), plan.Notify("reload bird"), plan.Validate("bird -p -c %s"))
	}
	if native { // after the files it includes (the validation of the main file reads them): rig run 476
		p.AddFile(birdNative, birdNativeConf(m), plan.Component("bird"), plan.Notify("reload bird"), plan.Validate("bird -p -c %s"))
	}
	if m.Ha != nil {
		gate := birdGate
		if m.Routing != nil && m.Routing.BGP != nil { // R-RTG-8: the node's role file, before the routing file that includes it
			gate = strings.Replace(birdGate, "exit 0\n", birdGateRole+"exit 0\n", 1)
		}
		// R-BGP-8: only the HA master runs the dmz_* sessions
		p.AddFile(BirdGateScript, gate, plan.Mode(0o755), plan.Component("bird"))
		p.AddFile(birdDropin, birdGateDropin, plan.Component("bird"), plan.Notify("daemon-reload", "reload bird"))
	}
	p.AddService("bird.service", "bird", true, "started")
}
