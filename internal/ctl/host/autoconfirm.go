// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"encoding/json"
	"fmt"
	electorhost "git.ashbyte.com/Firewallers/dmzd/internal/ha/elector/host"
	"net/netip"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// AfterAutoConfirm is called once after a takeover confirmed itself (R-CLI-71), with the model that was applied. `dmzctl takeover` sets it to start
// provisioning; it runs in the detached unit, so it does not depend on the operator's session. Nil: nothing follows.
var AfterAutoConfirm func(c *cli.Ctx, m *model.Model)

// enableDmzd is R-CLI-72: dmzd.service runs from the first confirm, so every later apply goes through the daemon. A failure is reported and never
// undoes the confirm.
func enableDmzd(c *cli.Ctx) {
	if r := c.ExecRaw(30*time.Second, applyCmd("systemctl", "enable", "--now", "dmzd.service")); r.Err != nil {
		fmt.Fprintf(c.Stderr, "note: dmzd.service did not start (%v): the takeover stays confirmed; see `systemctl status dmzd`\n", r.Err)
		return
	}
	c.Println("dmzd.service is enabled and running: every apply goes through the daemon.")
}

// VerifyWait bounds the retries of the verification (R-CLI-71): Attempts times, Interval apart (30 x 3 s = 90 s by default). Tests replace Sleep.
var VerifyWait = struct {
	Attempts int
	Interval time.Duration
	Sleep    func(time.Duration)
}{30, 3 * time.Second, time.Sleep}

// arpProbe is the split-ha gateway check (R-SPLIT-12); tests replace it.
var arpProbe = electorhost.ARPProbe

// check is one verification of R-CLI-71; Err is "" when it passed.
type check struct{ Name, Err string }

// VerifyBox is the verification of R-CLI-71 after the apply, in order: every configured address on its interface, a default route, the gateway
// (a ping for a static WAN, a lease gateway for DHCP), sshd active, sshd listening on port 22. It stops at the first failure and returns it.
func VerifyBox(c *cli.Ctx, m *model.Model) *check {
	step := func(name, detail string) { c.Journal.Event("step", "verify "+name+": "+detail) }
	// addresses
	var addrs []struct {
		Ifname   string `json:"ifname"`
		AddrInfo []struct {
			Local     string `json:"local"`
			Prefixlen int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	r := c.ExecRaw(10*time.Second, applyCmd("ip", "-j", "addr", "show"))
	if r.Err != nil || json.Unmarshal([]byte(r.Stdout), &addrs) != nil {
		return &check{"addresses", "cannot read `ip -j addr show`"}
	}
	split := m.SplitLive()
	has := func(ifname string, want model.Iface) bool {
		for _, a := range addrs {
			if a.Ifname != ifname {
				continue
			}
			for _, ai := range a.AddrInfo {
				if ip, err := netip.ParseAddr(ai.Local); err == nil && ip == want.Addr && ai.Prefixlen == want.Net.Bits() {
					return true
				}
			}
		}
		return false
	}
	type want struct {
		ifname string
		a      model.Iface
	}
	var wants []want
	add := func(l model.Link) {
		if l.Addr != nil {
			wants = append(wants, want{l.Name, *l.Addr})
		}
		for _, s := range l.Secondary {
			wants = append(wants, want{l.Name, s})
		}
	}
	if split {
		// R-SPLIT-12: no node IPv4 address on a live interface (the document's `address` is the network); the node's own address on each zone is its fixed
		// IPv6 link-local, and the WAN carries only slice VIPs, which the node may not hold yet
		if self, _, ok := m.SplitLL(); ok {
			for _, l := range m.Lans {
				wants = append(wants, want{l.Name, model.Iface{Addr: self, Net: netip.PrefixFrom(self, 64).Masked()}})
			}
		}
	} else {
		add(m.Wan.Link)
		for _, l := range m.Lans {
			add(l.Link)
		}
	}
	for _, w := range wants {
		if !has(w.ifname, w.a) {
			return &check{"addresses", w.a.String() + " is not on " + w.ifname}
		}
	}
	step("addresses", fmt.Sprintf("%d present", len(wants)))
	// default route and gateway
	var routes []struct {
		Dst, Gateway, Dev string
	}
	r = c.ExecRaw(10*time.Second, applyCmd("ip", "-j", "route", "show", "default"))
	if r.Err != nil || json.Unmarshal([]byte(r.Stdout), &routes) != nil || len(routes) == 0 {
		return &check{"default route", "there is no default route"}
	}
	step("default route", routes[0].Dev)
	if split && m.Wan.Gateway != nil {
		// R-SPLIT-12: a node that holds no slice has no IPv4 source for a ping; an ARP probe (sender 0.0.0.0) shows the gateway is there all the same
		if _, err := arpProbe(m.Wan.Name, *m.Wan.Gateway, 5*time.Second); err != nil {
			return &check{"gateway", m.Wan.Gateway.String() + " does not answer an ARP probe on " + m.Wan.Name + ": " + err.Error()}
		}
	} else if m.Wan.DHCP || m.Wan.Gateway == nil {
		if _, err := netip.ParseAddr(routes[0].Gateway); err != nil {
			return &check{"gateway", "the DHCP lease gave no gateway"}
		}
	} else if r := c.ExecRaw(15*time.Second, applyCmd("ping", "-c", "2", "-W", "2", m.Wan.Gateway.String())); r.Err != nil {
		return &check{"gateway", m.Wan.Gateway.String() + " does not answer a ping"}
	}
	step("gateway", "ok")
	// sshd: provisioning runs it (Q-CLI-18), and a console-installed box often has it stopped: start it once before judging it
	if unit(c, "is-active", "sshd") != "active" {
		c.ExecRaw(30*time.Second, applyCmd("systemctl", "enable", "--now", "sshd.service"))
		if unit(c, "is-active", "sshd") != "active" {
			return &check{"sshd", "sshd is not active (systemctl enable --now sshd.service did not start it: is openssh installed?)"}
		}
	}
	if r := c.ExecRaw(10*time.Second, applyCmd("ss", "-Hltn", "sport = :22")); r.Err != nil || strings.TrimSpace(r.Stdout) == "" {
		return &check{"sshd listening", "nothing listens on port 22"}
	}
	step("sshd", "active, listening on 22")
	return nil
}

// autoConfirm is R-CLI-71 in the detached run: verify, then confirm (without scheduling the installer removal); a failed check rolls back at once
// with the verified rollback of R-CLI-52 F2 and names the check. It returns the exit status and the status-file state.
func autoConfirm(c *cli.Ctx, m *model.Model) (int, string) {
	fail := func(name, detail string) (int, string) {
		fmt.Fprintf(c.Stderr, "the check %q failed: %s. Rolling back to the previous network management now.\n", name, detail)
		c.Journal.Event("step", "auto-confirm failed at "+name+": rolling back")
		if !finishRollback(c, readSnapshot(c)) {
			return 1, StFailed
		}
		fmt.Fprintln(c.Stderr, "rolled back; the timer is cancelled. Fix the cause above and run `dmzctl takeover` again.")
		return 1, StRolledBack
	}
	// the network settles after the apply (networkd configuring, a DHCP lease, the gateway's ARP): the checks are retried for a bounded time before a
	// failure counts (a DHCP WAN often has no lease yet when the apply returns)
	var f *check
	for i := 0; i < VerifyWait.Attempts; i++ {
		if f = VerifyBox(c, m); f == nil {
			break
		}
		if i < VerifyWait.Attempts-1 {
			c.Journal.Event("step", fmt.Sprintf("verify attempt %d failed at %s: retrying", i+1, f.Name))
			VerifyWait.Sleep(VerifyWait.Interval)
		}
	}
	if f != nil {
		return fail(f.Name, f.Err)
	}
	c.Journal.Event("step", "auto-confirm: every check passed")
	if rc := confirm(c, false); rc != 0 {
		return fail("confirm", "the confirm itself failed")
	}
	c.Println("Verified and confirmed: the box reaches its gateway and answers ssh. No second session was needed.")
	if AfterAutoConfirm != nil {
		AfterAutoConfirm(c, m)
	}
	return 0, StConfirmed
}
