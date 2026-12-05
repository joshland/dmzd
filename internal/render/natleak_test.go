// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

const natGuardHeader = "    chain nat_guard {\n        type filter hook postrouting priority srcnat + 10; policy accept;\n"

func natGuardRule(wan string) string {
	return `        oifname "` + wan + `" ip saddr @lan_nets counter name nat_leak drop comment "R-NAT-8: a LAN source after NAT (an entry without NAT) never leaves"` + "\n"
}

// R-NAT-8. TestNatGuard_RNAT8_AfterSrcnatOnlyWhereTheLanIsTranslated: wherever the `lan -> wan` NAT rule of R-NAT-3 is rendered (masquerade on a single box,
// snat to the WAN VIP on a VIP pair, masquerade on a shared WAN), the main ruleset declares the named counter nat_leak and, after the NAT chain, the chain
// nat_guard at postrouting priority srcnat + 10 (after the NAT core rewrote the source) that drops and counts what leaves that WAN still carrying a source of
// the same set (@lan_nets, the networks the NAT rule translates; never the VPN egress or a pinned snat network, which are not in it). rule_counters: false
// keeps the named counter. Without any zone allowed to the WAN there is no NAT rule and no guard. The goldens carry it.
func TestNatGuard_RNAT8_AfterSrcnatOnlyWhereTheLanIsTranslated(t *testing.T) {
	for _, tc := range []struct {
		example, nat string
		edit         func(string) string
		guard        bool
	}{
		{"gateway-standalone", "masquerade", nil, true},
		{"gateway-ha-vpn", "snat ip to 203.0.113.3", nil, true},
		{"gateway-ha-shared-wan", "masquerade", nil, true},
		{"gateway-vpn-policy", "masquerade", nil, true}, // rule_counters: false
		{"gateway-dns", "", func(s string) string { return strings.Replace(s, "lan_to_wan: allow", "lan_to_wan: deny", 1) }, false},
	} {
		name := tc.example
		if tc.edit != nil {
			name += "/lan_to_wan-deny"
		}
		t.Run(name, func(t *testing.T) {
			edit := tc.edit
			if edit == nil {
				edit = func(s string) string { return s }
			}
			nft := rqFile(t, rqPlanEdit(t, tc.example, edit), paths.NftFile)
			if !tc.guard {
				for _, no := range []string{"nat_guard", "nat_leak", "ip saddr @lan_nets"} {
					if strings.Contains(nft, no) {
						t.Errorf("no zone reaches the WAN, yet the ruleset has %q", no)
					}
				}
				return
			}
			rqOrder(t, name, nft, "    counter nat_leak {\n    }\n", "    chain postrouting {\n        type nat hook postrouting priority srcnat;\n",
				`oifname "wan0" ip saddr @lan_nets `, tc.nat+` comment "lan -> wan"`, natGuardHeader+natGuardRule("wan0")+"    }\n}\n")
			if strings.Count(nft, "counter name nat_leak") != 1 {
				t.Errorf("the guard is one rule: %d", strings.Count(nft, "counter name nat_leak"))
			}
			b, err := os.ReadFile(filepath.Join("..", "..", "reference", "golden", tc.example, "etc__dmz__nftables.nft"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(b), natGuardHeader+natGuardRule("wan0")) {
				t.Errorf("the golden of %s lacks the R-NAT-8 guard", tc.example)
			}
		})
	}
}

// R-NAT-8, R-FW-5. TestNatGuard_RNAT8_NotInTheHold: the hold ruleset forwards nothing (its forward chain drops everything, so no forwarded flow is ever
// confirmed in conntrack) and has no NAT; it keeps its two chains and no counter.
func TestNatGuard_RNAT8_NotInTheHold(t *testing.T) {
	hold := rqFile(t, rqPlan(t, "gateway-standalone", ""), paths.NftHold)
	if strings.Contains(hold, "nat_guard") || strings.Contains(hold, "nat_leak") || strings.Count(hold, "    chain ") != 2 {
		t.Errorf("the hold changed:\n%s", hold)
	}
}

const natHealNotify = `    out=$(/usr/bin/dmzctl conn nat-heal --why "VRRP MASTER, after the commit" 2>&1) || logger -t dmz-ha "dmzctl conn nat-heal failed (R-NAT-9): $(printf %s "$out" | head -c 300)"` + "\n"

// R-NAT-9, R-HA-9. TestNotify_RNAT9_MasterHealsRightAfterTheCommit: on every HA example (VIP and shared WAN) the MASTER step of notify.sh runs the self-heal
// right after `conntrackd -c` commits the external cache (report-84: the commit carried an entry without NAT across every failover) and before the caches
// are flushed and resynced, so the deletes reach the peer; no other state runs it; a node without a lan -> wan NAT rule does not.
func TestNotify_RNAT9_MasterHealsRightAfterTheCommit(t *testing.T) {
	for _, ex := range []string{"gateway-ha-vpn", "gateway-ha-6in4", "gateway-bird-ha", "gateway-ha-shared-wan", "gateway-ha-shared-wan-lab", "gateway-ha-shared-wan-secondary"} {
		t.Run(ex, func(t *testing.T) {
			sh := rqFile(t, rqPlan(t, ex, ""), kaNotify)
			rqOrder(t, ex, sh, "MASTER)\n", "    wait \"$CTPID\" || logger -t dmz-ha \"conntrackd -c (commit external cache) failed\"\n    tm commit\n"+natHealNotify+"    $CT -f ||", "BACKUP)")
			if strings.Count(sh, "nat-heal") != 2 { // the command and its failure line, once
				t.Errorf("the heal is in the MASTER step only:\n%s", sh)
			}
			b, err := os.ReadFile(filepath.Join("..", "..", "reference", "golden", ex, "usr__lib__dmz__ha__notify.sh"))
			if err != nil || !strings.Contains(string(b), natHealNotify) {
				t.Errorf("the golden notify.sh of %s lacks the heal (%v)", ex, err)
			}
		})
	}
	deny := rqFile(t, rqPlanEdit(t, "gateway-ha-shared-wan", func(s string) string { return strings.Replace(s, "lan_to_wan: allow", "lan_to_wan: deny", 1) }), kaNotify)
	if strings.Contains(deny, "nat-heal") {
		t.Errorf("no lan -> wan NAT, yet the notify heals")
	}
}

// R-NAT-9 (dhcpcd-hook.sh). TestHook_RNAT9_HealsOnceTheSharedWANHasItsLease runs the rendered dhcpcd hook of the shared-WAN example under sh with a fake
// dmzctl: for every lease event of the WAN (BOUND, REBOOT, RENEW, REBIND) it starts the self-heal in the background, naming the event; for another interface
// or another reason it does nothing; the hook still exits 0.
func TestHook_RNAT9_HealsOnceTheSharedWANHasItsLease(t *testing.T) {
	hook := rqFile(t, rqPlan(t, "gateway-ha-shared-wan", ""), sharedwanHook)
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "golden", "gateway-ha-shared-wan", "usr__lib__dmz__ha__dhcpcd-hook.sh"))
	if err != nil || !strings.Contains(string(b), "dmzctl conn nat-heal") {
		t.Errorf("the golden hook lacks the heal (%v)", err)
	}
	for _, tc := range []struct{ iface, reason, want string }{
		{"wan0", "BOUND", "conn nat-heal --why dhcpcd BOUND on wan0"},
		{"wan0", "REBOOT", "conn nat-heal --why dhcpcd REBOOT on wan0"},
		{"wan0", "RENEW", "conn nat-heal --why dhcpcd RENEW on wan0"},
		{"wan0", "REBIND", "conn nat-heal --why dhcpcd REBIND on wan0"},
		{"wan0", "EXPIRE", ""},
		{"lan0", "BOUND", ""},
	} {
		dir := t.TempDir()
		fake := "#!/bin/sh\necho \"$*\" >> " + dir + "/calls\n"
		for _, n := range []string{"dmzctl", "conntrack", "logger"} {
			if err := os.WriteFile(filepath.Join(dir, n), []byte(fake), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		script := strings.NewReplacer("/usr/bin/dmzctl", dir+"/dmzctl", "/usr/bin/conntrack", dir+"/conntrack", "logger ", dir+"/logger ",
			paths.HALeaseEnv, dir+"/lease.env", paths.HAAckFile, dir+"/ack", "mkdir -p "+paths.StateDir, "true").Replace(hook)
		sh := filepath.Join(dir, "hook.sh")
		if err := os.WriteFile(sh, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", sh)
		cmd.Env = append(os.Environ(), "interface="+tc.iface, "reason="+tc.reason, "new_ip_address=203.0.113.9")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s %s: %v %s", tc.iface, tc.reason, err, out)
		}
		var calls string
		for i := 0; i < 40; i++ { // the heal runs in the background
			c, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if calls = string(c); tc.want == "" || strings.Contains(calls, tc.want) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if tc.want != "" && !strings.Contains(calls, tc.want) {
			t.Errorf("%s %s: calls %q, want %q", tc.iface, tc.reason, calls, tc.want)
		}
		if tc.want == "" && strings.Contains(calls, "nat-heal") {
			t.Errorf("%s %s healed: %q", tc.iface, tc.reason, calls)
		}
	}
}

// R-NAT-9, R-HA-9 (the nat-heal failures of rig1-hostb, 2026-12-04): the notify script keeps what a failing heal printed and puts it in the journal line, so the
// cause is in the log; it no longer sends the output to /dev/null.
func TestNotify_RNAT9_AFailingHealLogsItsOutput(t *testing.T) {
	for _, ex := range []string{"gateway-ha-vpn", "gateway-ha-shared-wan", "gateway-ha-shared-wan-secondary"} {
		t.Run(ex, func(t *testing.T) {
			sh := rqFile(t, rqPlan(t, ex, ""), kaNotify)
			if strings.Contains(sh, `after the commit" >/dev/null 2>&1`) {
				t.Errorf("the heal's output is thrown away:\n%s", sh)
			}
			if !strings.Contains(sh, `2>&1) || logger -t dmz-ha "dmzctl conn nat-heal failed (R-NAT-9): $`) {
				t.Errorf("the failure line does not carry the output:\n%s", sh)
			}
		})
	}
}
