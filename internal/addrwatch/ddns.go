// SPDX-License-Identifier: GPL-2.0-only

package addrwatch

import (
	"context"
	"os"
	"sync"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/ddns"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// DDNSUnit is the update unit the daemon starts when the WAN address changes (R-DNS-30).
const DDNSUnit = "dmz-ddns-update.service"

// ddnsSender says whether this node sends the ddns names: dynamic DNS on, and on an HA pair the MASTER (R-DNS-27).
func ddnsSender(root string, m *model.Model) bool {
	if m == nil || !m.DDNSOn() {
		return false
	}
	return m.Ha == nil || haState(root) == "MASTER"
}

// DDNSFailures reads AL-DDNS-1's facts (R-DNS-30): the names of the document whose last update failed. ok is false when the rule does not apply (dynamic DNS
// off, no names, or an HA node that is not the MASTER: it sends nothing, so its old state says nothing).
func DDNSFailures(root string, m *model.Model) ([]alerts.DDNSFailure, bool) {
	if !ddnsSender(root, m) {
		return nil, false
	}
	b, _ := os.ReadFile(paths.RP(root, ddns.StateFile))
	st := ddns.ParseState(b)
	var out []alerts.DDNSFailure
	for _, e := range m.DDNS {
		if l, had := st[e.Name]; had && !l.OK {
			out = append(out, alerts.DDNSFailure{Name: e.Name, IP: l.IP, Result: l.Result})
		}
	}
	return out, true
}

// PublicIPv4 is the address the ddns names are kept at, as `dmzctl ddns update` chooses it (R-DNS-27 step 3): the WAN VIP, else the first global IPv4
// address of the WAN device, else the static WAN address; "" when none.
func PublicIPv4(ctx context.Context, run apply.Runner, m *model.Model) string {
	if m.Ha != nil && m.Ha.VipWan != nil {
		return m.Ha.VipWan.Addr.String()
	}
	if addrs, ok := globalV4(ctx, run); ok && len(addrs[m.Wan.Name]) > 0 {
		return addrs[m.Wan.Name][0]
	}
	if m.Wan.Addr != nil {
		return m.Wan.Addr.Addr.String()
	}
	return ""
}

// DDNSKick starts the update unit when the WAN address changes (R-DNS-30, Q-DNS-13), so a new DHCP address reaches DNS within one collection rather than at
// the next timer tick. The first address a sending node sees counts as a change too: after a daemon start that run finds every name unchanged and sends
// nothing (--if-changed), and after an HA failover the new MASTER sends at once. A node that does not send forgets the address.
type DDNSKick struct {
	mu   sync.Mutex
	last string
}

// Check looks at the address once and returns true when it started the unit.
func (k *DDNSKick) Check(ctx context.Context, run apply.Runner, root string, m *model.Model) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !ddnsSender(root, m) {
		k.last = ""
		return false
	}
	ip := PublicIPv4(ctx, run, m)
	if ip == "" {
		return false
	}
	prev := k.last
	k.last = ip
	if prev == ip {
		return false
	}
	run.Run(ctx, apply.Cmd{Argv: []string{"systemctl", "start", "--no-block", DDNSUnit}})
	return true
}
