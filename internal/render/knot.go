// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/pyyaml"
)

// Knot Resolver 6, the private recursive backend behind dnsdist (R-DNS-20): /etc/knot-resolver/config.yaml.
const (
	knotConf    = "/etc/knot-resolver/config.yaml"
	knotOldDrop = "/etc/systemd/system/knot-resolver.service.d/dmz-*.conf" // earlier releases put the log namespace on Knot
	knotService = "knot-resolver.service"
	knotPort    = "5301"
	knotHeader  = "# dmzd from /etc/dmz/gateway.yml - do not edit.\n# The private backend behind dnsdist: loopback only. DNSSEC validation is on by default in Knot Resolver 6.\n"
)

func init() { Register("knot", renderKnot) }

func knotBuild(m *model.Model) pyyaml.Map {
	c := m.DnsConf
	cfg := pyyaml.M(
		"logging", pyyaml.M("level", "notice", "target", "syslog"),
		"network", pyyaml.M("listen", []any{pyyaml.M("interface", []any{"127.0.0.1@" + knotPort})}),
		"local-data", pyyaml.M("addresses", pyyaml.M(dnsHealthName, "127.0.0.1")),
	)
	if !c.Dnssec {
		cfg = append(cfg, pyyaml.KV{K: "dnssec", V: pyyaml.M("enable", false)})
	}
	if c.Mode == "forward" && len(c.Servers) > 0 {
		servers := []any{}
		for _, a := range c.Servers {
			servers = append(servers, a.String())
		}
		cfg = append(cfg, pyyaml.KV{K: "forward", V: []any{pyyaml.M("subtree", ".", "servers", servers)}})
	}
	return cfg
}

// renderKnot implements R-DNS-20.
func renderKnot(m *model.Model, p *plan.Plan) {
	if distro.Of(m.Distro).DnsForwardOnly { // R-DNS-31: no Knot Resolver on this family: nothing owned, no package, no unit, no validator
		return
	}
	p.Own(knotConf, knotOldDrop)
	if len(dnsLans(m)) == 0 {
		p.AddService(knotService, "dns", false, "stopped")
		return
	}
	p.AddPackage("knot-resolver")
	p.AddFile(knotConf, knotHeader+pyyaml.Dump(knotBuild(m)), plan.Component("dns"), plan.Notify("restart knot-resolver"),
		plan.Validate("kresctl validate %s"))
	p.AddService(knotService, "dns", true, "started")
}
