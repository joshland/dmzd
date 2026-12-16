// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

const dnsmasqOn53 = "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"dnsmasq\",pid=812,fd=4))\n"
const fooOn53 = "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"foo\",pid=555,fd=4))\n"

var timerIdle = apply.Result{Stdout: "inactive\n", Code: 3}

// activeUnits makes the fake say that these units are installed (the default), active and enabled.
func activeUnits(e *env, units ...string) {
	for _, u := range units {
		e.run.On(`^systemctl is-active `+strings.ReplaceAll(u, ".", `\.`)+`$`, apply.Result{Stdout: "active\n"})
		e.run.On(`^systemctl is-enabled `+strings.ReplaceAll(u, ".", `\.`)+`$`, apply.Result{Stdout: "enabled\n"})
	}
}

// ssAt answers the dns ss query of the preflight, the plan, the suppression step (three looks) and then the post-apply check.
func ssAt(e *env, before, after string) {
	e.run.On(`^ss -H -lunpt sport = :53$`, apply.Result{Stdout: before}, apply.Result{Stdout: before}, apply.Result{Stdout: before}, apply.Result{Stdout: after})
}

func adopted(t *testing.T) *env {
	t.Helper()
	killWait, dnsRetryWait = 0, 0
	e := newEnv(t)
	if rc := e.ctl("adopt", "--write"); rc != 0 {
		t.Fatalf("adopt: %s", e.err)
	}
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, timerIdle)
	return e
}

func modelOf(t *testing.T, yml string) *model.Model {
	t.Helper()
	doc, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func planned(t *testing.T, e *env, m *model.Model, table []Competitor, keep ...string) []string {
	t.Helper()
	items, _ := SuppressPlan(newCtx(e), m, table, keep)
	var u []string
	for _, it := range items {
		u = append(u, it.Unit)
	}
	sort.Strings(u)
	return u
}

func TestSuppress_RCLI68_TableByFeature(t *testing.T) {
	all := make([]string, 0, len(Competitors))
	for _, c := range Competitors {
		all = append(all, c.Unit)
	}
	feature := func(f string) []string {
		var u []string
		seen := map[string]bool{}
		for _, c := range Competitors {
			if c.Feature == f && !seen[c.Unit] {
				seen[c.Unit] = true
				u = append(u, c.Unit)
			}
		}
		return u
	}
	birdYML, _ := os.ReadFile("../../../reference/examples/gateway-bird-ha.yml")
	for _, tc := range []struct {
		name    string
		m       func(t *testing.T, e *env) *model.Model
		must    []string
		mustNot []string
	}{
		{"draft (schema 2, R-CFG-55): network, firewall, dns, dhcp and time", func(t *testing.T, e *env) *model.Model { return modelOf(t, readDraft(t, e)) },
			append(append(append(append(feature("network"), feature("firewall")...), feature("dns")...), feature("dhcp")...), feature("time")...), feature("routing")},
		{"dns off: no dns servers (dnsmasq stays: it serves dhcp too)", func(t *testing.T, e *env) *model.Model {
			dnsOff(t, e)
			return modelOf(t, readDraft(t, e))
		}, []string{"dnsmasq.service", "dhcpd4.service"}, []string{"systemd-resolved.service", "unbound.service", "named.service"}},
		{"routing on (bird): frr and quagga", func(t *testing.T, e *env) *model.Model { return modelOf(t, string(birdYML)) },
			feature("routing"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := adopted(t)
			m := tc.m(t, e)
			activeUnits(e, all...)
			got := planned(t, e, m, Competitors)
			for _, w := range tc.must {
				if !contains(got, w) {
					t.Errorf("%s is not suppressed: %v", w, got)
				}
			}
			for _, w := range tc.mustNot {
				if contains(got, w) {
					t.Errorf("%s must not be suppressed: %v", w, got)
				}
			}
		})
	}
	// the time feature follows the model: m.Time is set exactly in a schema 2 document
	for _, f := range []string{"standalone/node.yml", "vip-ha/node-a.yml"} {
		b, _ := testutil.ReadExample(filepath.Join("../../../examples", f))
		m := modelOf(t, string(b))
		if got := Features(m)["time"]; got != (m.Time != nil) {
			t.Errorf("%s: time feature %v, Time %v", f, got, m.Time)
		}
	}
}

func readDraft(t *testing.T, e *env) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.root, "etc/dmz/gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestSuppress_RCLI68_ProtectedListIsNeverTouched(t *testing.T) {
	for _, u := range []string{"sshd.service", "sshd.socket", "sshd@10.0.0.1:22.service", "dmz-takeover-rollback.service", "dmzd.service", "systemd-networkd.service",
		"dnsdist.service", "kea-dhcp4.service", "knot-resolver.service", "chronyd.service", "bird.service", "keepalived.service", "nftables.service", "session-3.scope"} {
		if !ProtectedUnit(u) {
			t.Errorf("%s must be protected", u)
		}
	}
	for _, p := range []string{"sshd", "dnsdist", "kea-dhcp4", "chronyd", "dmzctl", "dmzd", "systemd"} {
		if !ProtectedProc(p) {
			t.Errorf("process %s must be protected", p)
		}
	}
	for _, c := range Competitors {
		if ProtectedUnit(c.Unit) {
			t.Errorf("the table lists the protected unit %s", c.Unit)
		}
	}
	e := adopted(t)
	m := modelOf(t, readDraft(t, e))
	activeUnits(e, "sshd.service", "dnsdist.service", "dmz-x.service", "dnsmasq.service")
	hostile := []Competitor{{"sshd.service", "hostile", "dns", false}, {"dnsdist.service", "hostile", "dns", false}, {"dmz-x.service", "hostile", "dns", false}, {"dnsmasq.service", "ok", "dns", false}}
	if got := planned(t, e, m, hostile); len(got) != 1 || got[0] != "dnsmasq.service" {
		t.Errorf("a hostile table entry must be refused: %v", got)
	}
	// a protected process on a needed port is never killed
	e.run.On(`^ss -H -lunpt sport = :53$`, apply.Result{Stdout: ssSshd})
	items, _ := SuppressPlan(newCtx(e), m, nil, nil)
	if len(items) != 0 {
		t.Errorf("sshd on port 53 was planned for suppression: %v", items)
	}
}

func TestTakeover_RCLI68_SuppressesBeforeTheApplyAndRecords(t *testing.T) {
	e := adopted(t)
	activeUnits(e, "dnsmasq.service")
	e.run.On(`^ps -o unit= -p 812`, apply.Result{Stdout: "dnsmasq.service\n"})
	ssAt(e, dnsmasqOn53, ssDnsdist)
	e.run.Log = nil
	if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
	}
	if !strings.Contains(e.out.String(), "suppressed dnsmasq.service: it would hold port 53 (dns is on)") {
		t.Errorf("no line for dnsmasq:\n%s", e.out)
	}
	arm, sup, applied := e.run.Index("systemd-run --unit="), e.run.Index("systemctl disable --now dnsmasq.service"), e.run.Index("nft -c -f") // the apply's first command
	if arm < 0 || sup < 0 || applied < 0 || !(arm < sup && sup < applied) {
		t.Errorf("order: timer armed (%d), suppression (%d), apply (%d):\n%s", arm, sup, applied, strings.Join(e.run.Log, "\n"))
	}
	if n := len(e.run.Ran("disable --now dnsmasq.service")); n != 1 {
		t.Errorf("dnsmasq disabled %d times (once: the unit and its port owner are one)", n)
	}
	items := ReadManifest(newCtx(e))
	if len(items) != 1 || items[0].Unit != "dnsmasq.service" || !items[0].WasActive || !items[0].WasEnabled || items[0].WasMasked || items[0].When == "" || !strings.Contains(items[0].Reason, "port 53") {
		t.Errorf("manifest: %+v", items)
	}
	b, _ := os.ReadFile(filepath.Join(e.root, strings.TrimPrefix(UnitsFile, "/")))
	if string(b) != "dnsmasq.service 1 1 0\n" {
		t.Errorf("units file for the rollback script: %q", b)
	}
	// the rollback script restores from it, in the existing 'only what exists' style (R-CLI-52, R-CLI-53)
	sc, _ := os.ReadFile(filepath.Join(e.root, "usr/lib/dmz/takeover-rollback.sh"))
	for _, w := range []string{"/var/lib/dmz/takeover-suppressed.units", `systemctl cat "$U"`, `systemctl unmask "$U"`, `systemctl enable "$U"`, `systemctl start --no-block "$U"`, "suppressed services are restored"} {
		if !strings.Contains(string(sc), w) {
			t.Errorf("rollback script lacks %q", w)
		}
	}
	if !strings.Contains(string(sc), "if systemctl cat NetworkManager.service") {
		t.Error("the NetworkManager guard of R-CLI-52 is gone")
	}
}

func TestConfirm_RCLI68_MasksExactlyTheManifest(t *testing.T) {
	e := adopted(t)
	activeUnits(e, "dnsmasq.service", "unbound.service")
	e.run.On(`^systemctl is-enabled unbound.service$`, apply.Result{Stdout: "masked\n"}) // already suppressed earlier: not in the manifest
	e.run.On(`^ps -o unit= -p 555`, apply.Result{Stdout: "-\n"})
	e.run.On(`^ss -H -lunpt sport = :53$`, apply.Result{Stdout: dnsmasqOn53 + fooOn53}, apply.Result{Stdout: dnsmasqOn53 + fooOn53}, apply.Result{Stdout: dnsmasqOn53 + fooOn53}, apply.Result{Stdout: ssDnsdist})
	e.run.On(`^ps -o unit= -p 812`, apply.Result{Stdout: "dnsmasq.service\n"})
	if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
		t.Fatalf("takeover rc %d\n%s", rc, e.err)
	}
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "active\n"})
	e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "active\n"})
	e.run.Log = nil
	if rc := e.ctl("confirm"); rc != 0 {
		t.Fatalf("confirm rc %d\n%s", rc, e.err)
	}
	masks := e.run.Ran("systemctl mask dnsmasq.service")
	if len(masks) != 1 || strings.Contains(masks[0], "foo") || strings.Contains(masks[0], "unbound") {
		t.Errorf("confirm masks exactly the manifest's units: %v", e.run.Ran("systemctl mask"))
	}
	if !strings.Contains(e.out.String(), "Masked the suppressed services") {
		t.Errorf("confirm does not say it masked:\n%s", e.out)
	}
	if _, err := os.Stat(filepath.Join(e.root, strings.TrimPrefix(UnitsFile, "/"))); err == nil {
		t.Error("after confirm a later rollback must not restore the suppressed units")
	}
}

func TestTakeover_RCLI68_KeepRefusesWhenTheUnitHoldsThePort(t *testing.T) {
	e := adopted(t)
	activeUnits(e, "dnsmasq.service", "unbound.service")
	e.run.On(`^ps -o unit= -p 812`, apply.Result{Stdout: "dnsmasq.service\n"})
	ssAt(e, dnsmasqOn53, ssDnsdist)
	e.run.Log = nil
	if rc := e.ctl("takeover", "--window", "5", "--keep", "dnsmasq.service"); rc != 1 {
		t.Fatalf("rc %d, want 1\n%s", rc, e.err)
	}
	if !strings.Contains(e.err.String(), "kept by --keep") || !strings.Contains(e.err.String(), "nothing was changed") {
		t.Errorf("stderr:\n%s", e.err)
	}
	for _, bad := range []string{"systemd-run", "systemctl disable", "systemctl enable"} {
		if n := e.run.Ran(bad); len(n) > 0 {
			t.Errorf("ran %q before the refusal: %v", bad, n)
		}
	}
	// a kept unit that holds nothing is simply left alone while the rest is suppressed
	e2 := adopted(t)
	activeUnits(e2, "dnsmasq.service", "unbound.service")
	ssAt(e2, "", ssDnsdist)
	if rc := e2.ctl("takeover", "--window", "5", "--keep", "dnsmasq"); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, e2.err)
	}
	if len(e2.run.Ran("disable --now dnsmasq")) != 0 || len(e2.run.Ran("disable --now unbound.service")) != 1 {
		t.Errorf("keep: %v", e2.run.Ran("disable --now"))
	}
}

func TestTakeover_RCLI68_ProcessWithoutUnitGetsTermThenKill(t *testing.T) {
	for _, tc := range []struct {
		name     string
		dies     bool
		wantKill bool
	}{{"gone after TERM", true, false}, {"survives TERM", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			e := adopted(t)
			e.run.On(`^ps -o unit= -p 555`, apply.Result{Stdout: "-\n"})
			if tc.dies {
				e.run.On(`^kill -0 555`, apply.Result{Code: 1})
			}
			ssAt(e, fooOn53, ssDnsdist)
			if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
				t.Fatalf("rc %d\n%s", rc, e.err)
			}
			term, kill := e.run.Index("kill -TERM 555"), e.run.Index("kill -KILL 555")
			if term < 0 || (kill >= 0) != tc.wantKill || (kill >= 0 && kill < term) {
				t.Errorf("TERM %d KILL %d:\n%s", term, kill, strings.Join(e.run.Log, "\n"))
			}
			items := ReadManifest(newCtx(e))
			if len(items) != 1 || !items[0].Process || items[0].Pid != 555 || !strings.Contains(items[0].Reason, "does not restart it") {
				t.Errorf("manifest: %+v", items)
			}
			if b, _ := os.ReadFile(filepath.Join(e.root, strings.TrimPrefix(UnitsFile, "/"))); len(b) != 0 {
				t.Errorf("a process is never restarted by the rollback: %q", b)
			}
		})
	}
}

func TestTakeover_RCLI68_InactiveDisabledUnitsAreLeftAlone(t *testing.T) {
	e := adopted(t)
	e.run.On(`^systemctl is-active unbound.service$`, apply.Result{Stdout: "inactive\n", Code: 3})
	e.run.On(`^systemctl is-enabled unbound.service$`, apply.Result{Stdout: "disabled\n", Code: 1})
	e.run.On(`^systemctl is-enabled named.service$`, apply.Result{Stdout: "masked\n"})
	if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, e.err)
	}
	if strings.Contains(e.out.String(), "suppressed") || len(e.run.Ran("disable --now unbound")) != 0 || len(e.run.Ran("disable --now named")) != 0 {
		t.Errorf("noise for units that are not in use:\n%s", e.out)
	}
	if items := ReadManifest(newCtx(e)); len(items) != 0 {
		t.Errorf("manifest: %+v", items)
	}
}

func TestTakeover_RCLI68_FailedSuppressionRollsBackAtOnce(t *testing.T) {
	e := adopted(t)
	activeUnits(e, "dnsmasq.service")
	e.run.On(`^systemctl disable --now dnsmasq.service`, apply.Result{Code: 1, Stderr: "boom"})
	if rc := e.ctl("takeover", "--window", "5"); rc != 1 {
		t.Fatalf("rc %d, want 1", rc)
	}
	for _, w := range []string{"sh /usr/lib/dmz/takeover-rollback.sh", "systemctl stop dmz-takeover-rollback.timer"} {
		if len(e.run.Ran(w)) == 0 {
			t.Errorf("did not run %q", w)
		}
	}
	if !strings.Contains(e.err.String(), `failed at "stopping dnsmasq.service"`) || len(e.run.Ran("nft -c")) != 0 {
		t.Errorf("stderr:\n%s", e.err)
	}
	if b, _ := os.ReadFile(filepath.Join(e.root, strings.TrimPrefix(UnitsFile, "/"))); string(b) != "dnsmasq.service 1 1 0\n" {
		t.Errorf("the manifest is written before the first change, so the rollback restores a half-done step: %q", b)
	}
}

func TestTakeover_RCLI68_SecondRunIsIdempotent(t *testing.T) {
	e := adopted(t)
	activeUnits(e, "dnsmasq.service")
	e.run.On(`^ps -o unit= -p 812`, apply.Result{Stdout: "dnsmasq.service\n"})
	ssAt(e, dnsmasqOn53, ssDnsdist)
	if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
		t.Fatalf("first: rc %d\n%s", rc, e.err)
	}
	// now the unit is masked and dnsdist holds the port
	e.run.On(`^systemctl is-active dnsmasq.service$`, apply.Result{Stdout: "inactive\n", Code: 3})
	e.run.On(`^systemctl is-enabled dnsmasq.service$`, apply.Result{Stdout: "masked\n"})
	e.run.On(`^ss -H -lunpt sport = :53$`, apply.Result{Stdout: ssDnsdist})
	e.run.Log = nil
	if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
		t.Fatalf("second: rc %d\n%s", rc, e.err)
	}
	if strings.Contains(e.out.String(), "suppressed") || len(e.run.Ran("disable --now dnsmasq")) != 0 {
		t.Errorf("the second run suppressed again:\n%s", e.out)
	}
}

func TestCheck_RCLI68_RowsAreWarnNotFix(t *testing.T) {
	e := adopted(t)
	e.run.On(`^ss -H -lunpt sport = :53$`, apply.Result{Stdout: dnsmasqOn53})
	e.run.On(`^ps -o unit= -p 812`, apply.Result{Stdout: "dnsmasq.service\n"})
	r, _ := rowOf(Rows(newCtx(e), filepath.Join(e.root, "etc/dmz/gateway.yml")), "port 53")
	if r.Level != "warn" || !strings.Contains(r.Detail, "dnsmasq (pid 812") || !strings.Contains(r.Detail, "in dnsmasq.service") || !strings.Contains(r.Detail, "will stop it") {
		t.Errorf("row %+v", r)
	}
}

// R-CLI-68: systemd-resolved is socket-activated (its varlink and monitor sockets), and systemd-networkd, which the takeover starts, talks to it: stopping only the
// service gets it started again at once and its stub takes port 53 back from dnsdist (rig run 729: the same pid still held 127.0.0.53 after the service was stopped).
// The sockets are suppressed with it, and BEFORE it, so that nothing is left to start it again.
func TestSuppress_RCLI68_ResolvedSocketsComeBeforeTheService(t *testing.T) {
	idx := map[string]int{}
	for i, c := range Competitors {
		if _, ok := idx[c.Unit]; !ok {
			idx[c.Unit] = i
		}
		if strings.HasPrefix(c.Unit, "systemd-resolved") && c.Feature != "dns" {
			t.Errorf("%s must be suppressed with dns, not %q", c.Unit, c.Feature)
		}
	}
	svc, ok := idx["systemd-resolved.service"]
	if !ok {
		t.Fatal("systemd-resolved.service is not in the table")
	}
	for _, s := range []string{"systemd-resolved-varlink.socket", "systemd-resolved-monitor.socket", "systemd-resolved.socket"} {
		i, ok := idx[s]
		if !ok {
			t.Errorf("%s is not in the table: socket activation would restart systemd-resolved", s)
			continue
		}
		if i > svc {
			t.Errorf("%s (row %d) must come before systemd-resolved.service (row %d)", s, i, svc)
		}
		if ProtectedUnit(s) {
			t.Errorf("%s must not be protected", s)
		}
	}
}

// R-CLI-68: systemd-time-wait-sync waits for systemd-timesyncd's signal that the clock is synchronised. Once the takeover replaces timesyncd with chrony that
// signal never comes, the boot never reaches time-sync.target and what is ordered after it (sshd on the Arch cloud image) never starts after a reboot (local
// KVM test 2026-11-22: the box came back without ssh). It is suppressed together with timesyncd, and only when the time service is on.
func TestSuppress_RCLI68_TimeWaitSyncGoesWithTimesyncd(t *testing.T) {
	const tws = "systemd-time-wait-sync.service"
	b, err := testutil.ReadExample("../../../examples/standalone/node.yml")
	if err != nil {
		t.Fatal(err)
	}
	on := modelOf(t, string(b))
	if on.Time == nil {
		t.Fatal("examples/standalone/node.yml should have the time service on")
	}
	e := adopted(t)
	activeUnits(e, "systemd-timesyncd.service", tws)
	got := planned(t, e, on, Competitors)
	if !contains(got, tws) || !contains(got, "systemd-timesyncd.service") {
		t.Errorf("time on: %s and systemd-timesyncd.service must both be suppressed: %v", tws, got)
	}
	off := *on
	off.Time = nil
	if got := planned(t, e, &off, Competitors); contains(got, tws) {
		t.Errorf("time off: %s must stay: %v", tws, got)
	}
}

// R-CLI-68, Q-CLI-21: the other sources of network configuration on Arch are suppressed with the rest.
func TestSuppress_RCLI68_ArchNetworkConfigSources(t *testing.T) {
	e := adopted(t)
	m := modelOf(t, readDraft(t, e))
	want := []string{"dhcpcd.service", "iwd.service", "wpa_supplicant.service", "connman.service", "wicd.service"}
	activeUnits(e, want...)
	got := planned(t, e, m, Competitors)
	for _, w := range want {
		if !contains(got, w) {
			t.Errorf("%s is not suppressed: %v", w, got)
		}
	}
	if kept := planned(t, e, m, Competitors, "iwd.service"); contains(kept, "iwd.service") {
		t.Errorf("--keep exempts a unit: %v", kept)
	}
}

// R-CLI-68 (Q-PKG-9): Debian's ifupdown is suppressed at boot without a stop (a stop runs ifdown -a and takes the management address away before
// networkd has it): networking.service is disabled, never stopped; ifup@.service, the template udev starts, is recorded with it; confirm masks both.
func TestTakeover_RCLI68_IfupdownDisabledNotStopped(t *testing.T) {
	e := adopted(t)
	activeUnits(e, "networking.service")
	e.run.On(`^systemctl is-enabled ifup@\.service$`, apply.Result{Stdout: "static\n"})
	ssAt(e, "", ssDnsdist)
	e.run.Log = nil
	if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
	}
	if n := len(e.run.Ran("disable --now networking.service")); n != 0 {
		t.Error("networking.service stopped: ifdown -a would take the addresses away")
	}
	if n := len(e.run.Ran("systemctl disable networking.service")); n != 1 {
		t.Errorf("networking.service disabled %d times, want 1", n)
	}
	if len(e.run.Ran("ifup@.service")) != 0 && len(e.run.Ran("disable ifup@.service")) != 0 {
		t.Error("the template has nothing to disable")
	}
	var units []string
	for _, it := range ReadManifest(newCtx(e)) {
		units = append(units, it.Unit)
		if !it.KeepRunning {
			t.Errorf("%s is not KeepRunning", it.Unit)
		}
	}
	if strings.Join(units, " ") != "networking.service ifup@.service" {
		t.Errorf("manifest %v", units)
	}
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "active\n"})
	e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "active\n"})
	e.run.Log = nil
	if rc := e.ctl("confirm"); rc != 0 {
		t.Fatalf("confirm rc %d: %s", rc, e.err)
	}
	if len(e.run.Ran("systemctl mask networking.service ifup@.service")) != 1 {
		t.Errorf("confirm does not mask both: %v", e.run.Log)
	}
}
