// SPDX-License-Identifier: GPL-2.0-only

package model

// ResolveLinksOnly is the model of a node.yml that declares links and no role (R-CLI-120, Q-CLI-28): the links and the LLDP default, and an empty WAN
// (no device, no address) so that the network renderer's link part can run on it. Only validate.LinksOnly's documents come here.
func ResolveLinksOnly(doc any) *Model {
	cfg, _ := doc.(dict)
	m := &Model{Hostname: str(get(cfg, "hostname")), Wan: &Wan{}, Links: []NetLink{}, Raw: cfg}
	m.LLDP = resolveLLDP(cfg)
	for _, x := range items(cfg, "links") {
		m.Links = append(m.Links, resolveNetlink(x.(dict)))
	}
	return m
}
