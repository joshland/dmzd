// SPDX-License-Identifier: GPL-2.0-only

package apply

import "strings"

// Impact classes of an action (R-APPLY-57), from the mildest to the worst. They are provisional: real cases harden them (Q-APPLY-12).
const (
	ImpactNone         = "none"          // a file is written, nothing reads it now
	ImpactControlPlane = "control-plane" // a daemon reloads or restarts; no packet in flight is affected
	ImpactFlows        = "flows"         // some existing flows may break
	ImpactRole         = "role"          // the node may change its HA role
)

var impactRank = map[string]int{ImpactNone: 0, ImpactControlPlane: 1, ImpactFlows: 2, ImpactRole: 3}

// handlerImpact classifies each handler of R-APPLY-6. A handler this table does not know counts as flows: unknown is not safe.
var handlerImpact = map[string]string{
	"daemon-reload":            ImpactNone,
	"reload apparmor":          ImpactNone, // R-SEC-50: the profile is replaced; the confined daemon keeps running
	"set hostname":             ImpactNone, // R-CFG-64: the name of the box, no packet
	"update ddns":              ImpactNone, // R-DNS-30: an HTTPS request to the DNS provider; nothing on the box changes
	"reload sysctl":            ImpactFlows,
	"reload networkd":          ImpactFlows,
	"reload nftables":          ImpactFlows,
	"reload publish":           ImpactNone,  // open connections stay on the old worker (R-FW-49)
	"restart publish":          ImpactFlows, // the proxy's connections end
	"restart dmz-nic-tune":     ImpactFlows,
	"restart conntrackd":       ImpactFlows,
	"apply shaping":            ImpactFlows,
	"reload bird":              ImpactFlows,
	"reload vpn namespaces":    ImpactFlows,
	"restart strongswan":       ImpactFlows, // R-IPSEC-5: the IKE and child SAs are negotiated again
	"reload swanctl":           ImpactFlows, // a changed connection renegotiates; the others keep their SAs
	"restart dhcpcd-wan":       ImpactFlows, // R-SW-46: the active node's WAN is down until dhcpcd has the lease again
	"restart kea":              ImpactControlPlane,
	"restart chrony":           ImpactControlPlane,
	"restart knot-resolver":    ImpactControlPlane,
	"restart dnsdist":          ImpactControlPlane,
	"reload dnsdist":           ImpactControlPlane,
	"restart dmz-dnsnames":     ImpactControlPlane,
	"reload dmz-dnsnames":      ImpactControlPlane,
	"restart journald@dmz-dns": ImpactControlPlane,
	"restart keepalived":       ImpactRole,
	"reload keepalived":        ImpactRole,
	"restart dmz-ha-guard":     ImpactRole,
	"reload dmz-ha-guard":      ImpactRole,
}

// HandlerImpact is the class of one handler.
func HandlerImpact(h string) string {
	if c, ok := handlerImpact[h]; ok {
		return c
	}
	return ImpactFlows
}

func worse(a, b string) string {
	if impactRank[b] > impactRank[a] {
		return b
	}
	return a
}

// planImpact is the worst class over every action of the plan (R-APPLY-57): its handlers, its unit actions (stopping or disabling a unit
// ends what it served), its deleted links and its blocked cuts. A plan with nothing to do is none.
func planImpact(c *ChangePlan) string {
	out := ImpactNone
	for _, h := range c.Handlers {
		out = worse(out, HandlerImpact(h))
	}
	for _, s := range c.Services {
		switch {
		case s.Action == "stop" || s.Action == "disable":
			out = worse(out, ImpactFlows)
		case strings.HasPrefix(s.Name, "keepalived") || strings.HasPrefix(s.Name, "dmz-ha-guard"):
			out = worse(out, ImpactRole)
		default:
			out = worse(out, ImpactControlPlane)
		}
	}
	if len(c.Drops) > 0 || len(c.Blocked) > 0 {
		out = worse(out, ImpactFlows)
	}
	return out
}
