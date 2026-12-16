// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// R-CFG-64 (Q-CFG-16): a new /etc/hostname runs `hostnamectl set-hostname` with the file's name, at impact none, after the firewall's ruleset is loaded (report-144: systemd-resolved
// announces a new name on every link, and only that ruleset keeps the WAN silent, R-SW-17); a
// handler with no /etc/hostname (a rollback to a box that had none) leaves the running name alone and does not fail.
func TestHostname_RCFG64_HandlerSetsTheName(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/hostname", "gw1.example.net\n", plan.Component("other"), plan.Notify("set hostname"))
	p.AddFile("/etc/nftables.conf", "x", plan.Component("firewall"), plan.Notify("reload nftables"))
	p.AddFile("/etc/x.conf", "x", plan.Component("network"), plan.Notify("daemon-reload", "reload sysctl"))
	e, fsys, run := newEnv(t, p, Extras{}, nil)
	apply(t, e)
	var order []string
	for _, l := range run.Log {
		for _, k := range []string{"daemon-reload", "hostnamectl set-hostname gw1.example.net", "sysctl -e -p", "nft -f /etc/nftables.conf"} {
			if strings.Contains(l, k) {
				order = append(order, k)
			}
		}
	}
	if want := "daemon-reload|sysctl -e -p|nft -f /etc/nftables.conf|hostnamectl set-hostname gw1.example.net"; strings.Join(order, "|") != want {
		t.Errorf("order %v, want %s", order, want)
	}
	if HandlerImpact("set hostname") != ImpactNone {
		t.Errorf("impact %s", HandlerImpact("set hostname"))
	}
	if err := fsys.Remove("/etc/hostname"); err != nil {
		t.Fatal(err)
	}
	if err := e.handler(t.Context(), "set hostname"); err != nil {
		t.Errorf("no /etc/hostname: %v", err)
	}
}

// R-CFG-64, R-CFG-65, R-APPLY-50: the review says the box's new name, and that the prompt changes at the next login.
func TestHostname_RCFG64_ReviewSaysTheNewName(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/hostname", "gw1.example.net\n", plan.Component("network"), plan.Notify("set hostname"))
	p.AddFile("/etc/profile.d/20-prompt.sh", "x\n", plan.Component("network"))
	got := strings.Join(effects(&ChangePlan{Handlers: []string{"set hostname"}, Files: []FileChange{{Path: "/etc/profile.d/20-prompt.sh"}}}, p), "\n")
	for _, want := range []string{"the box's name becomes gw1.example.net", "the login prompt's name changes"} {
		if !strings.Contains(got, want) {
			t.Errorf("effects lack %q:\n%s", want, got)
		}
	}
}
