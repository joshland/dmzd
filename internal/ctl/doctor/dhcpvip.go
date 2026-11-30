// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"fmt"
	"os/exec"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// ExecDHCPVIPSenders reads the loaded ruleset's DHCP-to-VIP sender sets (R-DHCP-15).
func ExecDHCPVIPSenders() ([]metrics.DHCPVIPSender, error) {
	out, err := exec.Command("nft", "-j", "list", "ruleset").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return metrics.ParseDHCPVIPSenders(string(out)), nil
}

// checkDHCPToVIP is R-DHCP-15 in the doctor: every host that sent DHCP by unicast to a LAN VIP in the last hour is listed as AL-DHCP-1, with the
// addresses it should use instead; none is an OK line. Only the node holding the VIP can list one (the standby never receives such a packet).
func checkDHCPToVIP(env Env, m *model.Model) []Finding {
	vips := m.DhcpVips()
	if len(vips) == 0 || env.DHCPVIPSenders == nil {
		return nil
	}
	senders, err := env.DHCPVIPSenders()
	if err != nil {
		return []Finding{{Check: "dhcp.vip", Level: Warn, Text: "the loaded firewall cannot be read (" + firstLine(err.Error()) + "): DHCP sent to the VIP is not checked (run as root; is nftables loaded?)"}}
	}
	if len(senders) == 0 {
		return []Finding{{Check: "dhcp.vip", Level: OK, Text: "no DHCP was sent to the VIP by unicast in the last hour"}}
	}
	sn := &metrics.Snapshot{}
	for _, s := range senders {
		sn.Samples = append(sn.Samples, metrics.Sample{Name: "dmz_dhcp_to_vip_sender", Value: 1, Labels: []metrics.Label{{K: "kind", V: s.Kind}, {K: "sender", V: s.Sender}}})
	}
	var out []Finding
	for _, c := range alerts.DHCPToVIP(alerts.DHCPVIPAddresses(vips))(sn, nil) {
		out = append(out, Finding{Check: "dhcp.vip", Level: Defect, Alert: c.ID, Text: c.Reason})
	}
	for _, s := range senders { // a client renews by broadcast at rebinding: listed, not a defect (owner, 2026-11-30)
		if s.Kind != "relay" {
			out = append(out, Finding{Check: "dhcp.vip", Level: OK, Text: "the DHCP client " + s.Sender + " sent to the VIP by unicast; Kea does not answer there, it renews by broadcast at rebinding"})
		}
	}
	return out
}
