// SPDX-License-Identifier: GPL-2.0-only

package ctlnet

import (
	"encoding/json"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// WANIPv4 is the first global-scope IPv4 address on the device (`ip -j -4 addr show dev <dev>`), or "".
func WANIPv4(c *cli.Ctx, dev string) string {
	r := c.ExecRaw(0, apply.Cmd{Argv: []string{"ip", "-j", "-4", "addr", "show", "dev", dev}})
	var links []struct {
		AddrInfo []struct {
			Scope string `json:"scope"`
			Local string `json:"local"`
		} `json:"addr_info"`
	}
	out := strings.TrimSpace(r.Stdout)
	if out == "" {
		out = "[]"
	}
	if json.Unmarshal([]byte(out), &links) != nil {
		return ""
	}
	for _, l := range links {
		for _, a := range l.AddrInfo {
			if a.Scope == "global" {
				return a.Local
			}
		}
	}
	return ""
}

// PublicIPv4 is the address the world sees for this node's WAN, as the HE update has always chosen it (R-HE-6 step 2): with HA and `ha.vip.wan` the
// WAN VIP, else the first global IPv4 address on the WAN device, else the static WAN address; "" when there is none yet.
func PublicIPv4(c *cli.Ctx, m *model.Model) string {
	if m.Ha != nil && m.Ha.VipWan != nil {
		return m.Ha.VipWan.Addr.String()
	}
	if ip := WANIPv4(c, m.Wan.Name); ip != "" {
		return ip
	}
	if m.Wan.Addr != nil {
		return m.Wan.Addr.Addr.String()
	}
	return ""
}
