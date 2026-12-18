// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"bytes"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

func publishTestPlan() *plan.Plan {
	p := &plan.Plan{}
	p.AddFile("/etc/haproxy/dmzd.cfg", "x", plan.Component("firewall"), plan.Notify("reload publish"))
	p.AddFile("/etc/systemd/system/dmz-publish.socket", "x", plan.Component("firewall"), plan.Notify("daemon-reload", "restart publish"))
	p.AddFile("/etc/nftables.conf", "x", plan.Component("firewall"), plan.Notify("reload nftables"))
	return p
}

// TestPublish_RFW49_HandlersAndOrder: the rules are loaded before the proxy starts; changed ports restart the socket, changed names only reload the proxy.
func TestPublish_RFW49_HandlersAndOrder(t *testing.T) {
	e, fsys, run := newEnv(t, publishTestPlan(), Extras{}, nil)
	apply(t, e)
	log := strings.Join(run.Log, "\n")
	nft, restart := strings.Index(log, "nft -f /etc/nftables.conf"), strings.Index(log, "systemctl restart dmz-publish.socket")
	if acct := strings.Index(log, "systemd-sysusers /etc/sysusers.d/dmz-publish.conf"); acct < 0 || acct > restart {
		t.Errorf("the proxy's account is not made before it starts:\n%s", log)
	}
	if nft < 0 || restart < nft {
		t.Errorf("the ruleset is not loaded before the proxy restarts:\n%s", log)
	}
	if strings.Contains(log, "systemctl reload dmz-publish.service") {
		t.Errorf("a restart did not replace the reload:\n%s", log)
	}
	p := publishTestPlan()
	p.File("/etc/haproxy/dmzd.cfg").Content = "y\n"
	e, _, run = newEnvOn(t, fsys, p, Extras{}, nil)
	apply(t, e)
	log = strings.Join(run.Log, "\n")
	if !strings.Contains(log, "systemctl reload dmz-publish.service") || strings.Contains(log, "restart dmz-publish.socket") {
		t.Errorf("a changed name must only reload the proxy:\n%s", log)
	}
	if HandlerImpact("reload publish") != ImpactNone || HandlerImpact("restart publish") != ImpactFlows {
		t.Error("impact classes")
	}
}

// TestPublish_RFW49_FailureIsAWarning: a proxy that does not start never fails the apply, from the handler or the services step.
func TestPublish_RFW49_FailureIsAWarning(t *testing.T) {
	p := publishTestPlan()
	p.AddService("dmz-publish.socket", "firewall", true, "started")
	p.AddService("dmz-publish.service", "firewall", true, "started")
	e, _, run := newEnv(t, p, Extras{}, nil)
	var out bytes.Buffer
	e.Out = &out
	run.On(`systemctl restart dmz-publish.socket`, Result{Code: 1, Stderr: "failed"})
	run.On(`^systemctl is-enabled dmz-publish`, Result{Stdout: "enabled\n"})
	run.On(`^systemctl is-active dmz-publish`, Result{Code: 3, Stdout: "failed\n"})
	run.On(`^systemctl start dmz-publish`, Result{Code: 1, Stderr: "failed"})
	apply(t, e)
	if n := strings.Count(out.String(), "published names are not served"); n != 3 {
		t.Errorf("%d warnings, want 3 (the handler, the socket, the service):\n%s", n, out.String())
	}
}

// TestPublish_RFW49_RemovedStopsTheUnits: without firewall.publish the units are stopped and disabled and their files removed.
func TestPublish_RFW49_RemovedStopsTheUnits(t *testing.T) {
	const unit = "/etc/systemd/system/dmz-publish.service"
	p := &plan.Plan{}
	p.OwnQuiet(unit)
	fsys := NewMemFS()
	fsys.Put(unit, "old", 0o644)
	e, _, run := newEnvOn(t, fsys, p, Extras{}, nil)
	run.On(`^systemctl is-enabled dmz-publish`, Result{Stdout: "enabled\n"})
	run.On(`^systemctl is-active dmz-publish`, Result{Stdout: "active\n"})
	apply(t, e)
	for _, c := range []string{"systemctl stop dmz-publish.service", "systemctl stop dmz-publish.socket", "systemctl disable dmz-publish.service", "systemctl disable dmz-publish.socket"} {
		if len(run.Ran(c)) == 0 {
			t.Errorf("not run: %s\n%v", c, run.Log)
		}
	}
	if _, err := fsys.ReadFile(unit); err == nil {
		t.Error("the stale unit is still there")
	}
}
