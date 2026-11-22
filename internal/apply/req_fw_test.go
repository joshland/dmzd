// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// R-FW-3: a ruleset that fails `nft -c -f` is not installed and the apply fails; the installed file stays as it was.
func TestValidate_RFW3_RulesetCheckGuardsInstall(t *testing.T) {
	for _, path := range []string{"/etc/dmz/nftables.nft", "/etc/dmz/nftables.hold"} {
		p := &plan.Plan{}
		p.AddFile(path, "table inet dmz {", plan.Component("firewall"), plan.Notify("reload nftables"), plan.Validate("/usr/bin/nft -c -f %s"))
		e, fsys, run := newEnv(t, p, Extras{}, nil)
		fsys.Put(path, "old ruleset", 0o644)
		run.On(`nft -c -f `, Result{Code: 1, Stderr: "Error: syntax error"})
		if _, err := e.Apply(context.Background()); err == nil || !strings.Contains(err.Error(), "syntax error") {
			t.Fatalf("%s: err = %v", path, err)
		}
		if c, _ := fsys.Content(path); !strings.HasPrefix(c, "old ruleset") {
			t.Errorf("%s: the file was replaced: %q", path, c)
		}
		if len(run.Ran("reload nftables")) != 0 || len(run.Ran("systemctl reload nftables")) != 0 {
			t.Errorf("%s: nftables reloaded after a failed check", path)
		}
		if len(run.Ran("nft -c -f")) == 0 {
			t.Errorf("%s: the ruleset was never checked", path)
		}
	}
}

// R-FW-8: before sysctl and network files are converged the hold is installed and, when no table is loaded, loaded.
func TestHold_RFW8_LoadedBeforeSysctlAndNetwork(t *testing.T) {
	build := func() *plan.Plan {
		p := &plan.Plan{}
		p.AddFile("/etc/sysctl.d/90-dmz.conf", "net.ipv4.ip_forward = 1", plan.Component("network"), plan.Notify("reload sysctl"))
		p.AddFile("/etc/systemd/network/10-dmz-wan.network", "[Match]\nName=wan0", plan.Component("network"), plan.Notify("reload networkd"))
		p.AddFile("/etc/dmz/nftables.hold", "table inet dmz\n", plan.Component("hold"))
		return p
	}
	e, fsys, run := newEnv(t, build(), Extras{}, nil) // `nft list table inet dmz` fails: nothing is loaded
	apply(t, e)
	if c, ok := fsys.Content("/etc/dmz/nftables.hold"); !ok || !strings.HasPrefix(c, "table inet dmz") {
		t.Fatal("hold not installed")
	}
	load := run.Index("nft -f /etc/dmz/nftables.hold")
	if load < 0 {
		t.Fatal("the hold was not loaded")
	}
	if run.Index("nft list table inet dmz") > load {
		t.Error("the table was not checked before the hold load")
	}
	for _, later := range []string{"sysctl -e -p /etc/sysctl.d/90-dmz.conf", "networkctl reload"} {
		if i := run.Index(later); i >= 0 && i < load {
			t.Errorf("%q ran before the hold was loaded", later)
		}
	}
	// a table already loaded: the hold is not loaded again
	e2, _, run2 := newEnv(t, build(), Extras{}, nil)
	run2.On(`^nft list table inet dmz`, Result{})
	apply(t, e2)
	if len(run2.Ran("nft -f /etc/dmz/nftables.hold")) != 0 {
		t.Error("the hold replaced a loaded ruleset")
	}
}
