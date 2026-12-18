// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// R-CLI-68 (local KVM bed 2026-12-15, the rig-deb setup): the takeover records the active ifupdown units, kills the DHCP client of each one still running
// after the apply (SIGKILL: no release, the address stays) and leaves a static interface's unit alone; the rollback restarts what ran before.
func TestTakeover_RCLI68_IfupdownClientsKilledAndRecorded(t *testing.T) {
	e := adopted(t)
	ssAt(e, "", ssDnsdist)
	e.run.On(`^systemctl list-units --type=service --state=active .*networking\.service ifup@\*\.service$`,
		apply.Result{Stdout: "networking.service loaded active exited Raise network interfaces\nifup@ens3.service loaded active exited ifup for ens3\n"})
	e.run.On(`^systemctl show -P ControlGroup ifup@ens3\.service$`, apply.Result{Stdout: "/system.slice/system-ifup.slice/ifup@ens3.service\n"})
	e.run.On(`^systemctl show -P ControlGroup networking\.service$`, apply.Result{Stdout: "/system.slice/networking.service\n"})
	e.run.On(`^sh -c cat .* /system\.slice/system-ifup\.slice/ifup@ens3\.service$`, apply.Result{Stdout: "630\n631\n"})
	e.run.On(`^sh -c cat .* /system\.slice/networking\.service$`, apply.Result{}) // static: no process
	e.run.Log = nil
	if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
	}
	if got := readFile(t, e.root, BeforeDir+"/"+beforeIfup); got != "networking.service\nifup@ens3.service\n" {
		t.Errorf("recorded %q", got)
	}
	if n := len(e.run.Ran("systemctl kill --signal=SIGKILL --kill-whom=all ifup@ens3.service")); n != 1 {
		t.Errorf("the DHCP client of ifup@ens3 killed %d times, want 1", n)
	}
	if n := len(e.run.Ran("kill --signal=SIGKILL --kill-whom=all networking.service")); n != 0 {
		t.Error("a unit with no process left (static) was killed")
	}
	if len(e.run.Ran("ifup@ens3.service")) > 0 && len(e.run.Ran("stop ifup@ens3")) != 0 {
		t.Error("ifup@ens3 stopped: its ifdown releases the lease")
	}
	apl, kill := -1, -1
	for i, l := range e.run.Log {
		if strings.Contains(l, "nft delete table inet dmz-adopt") && apl < 0 {
			apl = i
		}
		if strings.Contains(l, "--kill-whom=all ifup@ens3.service") {
			kill = i
		}
	}
	if apl < 0 || kill < apl {
		t.Errorf("the client is killed after the apply (apply end %d, kill %d)", apl, kill)
	}
}

// R-CLI-68: the rollback's half, run with shims: each recorded unit restarted in order, nothing without the record, and in the assembled script after the
// network manager step and before the live restore of the addresses.
func TestRollbackScript_RCLI68_RestartsIfupdown(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	// the record in either order (the takeover writes ifup@IF first, as on the bed): networking.service is restarted first all the same
	// and a record of networking.service alone (the unit of an allow-hotplug ens3 had failed before the takeover): ifquery names ens3 all the same
	for _, units := range []string{"networking.service\nifup@ens3.service\n", "ifup@ens3.service\nnetworking.service\n", "networking.service\n", ""} {
		dir := t.TempDir()
		bin, logf := filepath.Join(dir, "bin"), filepath.Join(dir, "calls.log")
		before := filepath.Join(dir, "state/takeover-before")
		for _, d := range []string{bin, before} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for _, cmd := range []string{"systemctl", "logger", "timeout", "ip", "ifquery"} {
			body := "echo \"" + cmd + " $*\" >> " + logf + "\n"
			if cmd == "ifquery" {
				body += "[ \"$2\" = --allow=hotplug ] && echo ens3\n"
			}
			if cmd == "timeout" {
				body += "shift; exec \"$@\"\n"
			}
			if err := os.WriteFile(filepath.Join(bin, cmd), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if units != "" {
			if err := os.WriteFile(filepath.Join(before, "ifupdown.units"), []byte(units), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(sh, "-c", strings.ReplaceAll(restoreIfupdown, "/var/lib/dmz/", filepath.Join(dir, "state")+"/"))
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "DMZ_TEST=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("script: %v\n%s", err, out)
		}
		b, _ := os.ReadFile(logf)
		calls := string(b)
		i, j := strings.Index(calls, "systemctl restart networking.service"), strings.Index(calls, "systemctl restart ifup@ens3.service")
		if units != "" && (i < 0 || j < i) {
			t.Errorf("not restarted in order:\n%s", calls)
		}
		if strings.Count(calls, "\nsystemctl restart networking.service\n") > 1 || strings.Count(calls, "\nsystemctl restart ifup@ens3.service\n") > 1 {
			t.Errorf("a unit restarted twice:\n%s", calls)
		}
		if f := strings.Index(calls, "ip addr flush dev ens3 scope global"); units != "" && (f < 0 || f > i) {
			t.Errorf("ens3's global addresses not flushed before networking.service (an address already there fails ifup):\n%s", calls)
		}
		if w := strings.Index(calls, "systemctl show -P SubState ifup@ens3.service"); units != "" && w < j {
			t.Errorf("no wait for ifup@ens3 to end (the live restore would add the address first):\n%s", calls)
		}
		if units == "" && strings.Contains(calls, "restart") {
			t.Errorf("restarted without a record:\n%s", calls)
		}
	}
	script := assembleRollbackScript("0", "", "RC=0\nexit $RC\n")
	nm, ifup, live := strings.Index(script, "NetworkManager-dispatcher.service"), strings.Index(script, "ifupdown.units"), strings.Index(script, "RC=0")
	if nm < 0 || ifup < nm || live < ifup {
		t.Errorf("ifupdown comes back after the network manager and before the live restore (%d %d %d)", nm, ifup, live)
	}
}
