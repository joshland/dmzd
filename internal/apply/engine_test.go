// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

func init() { Sleep = func(time.Duration) {} }

// newEnv returns an engine on an in-memory file system with a recording runner. systemctl answers "not enabled, not active" for everything.
func newEnv(t *testing.T, p *plan.Plan, x Extras, mod func(*Options)) (*Engine, *MemFS, *FakeRunner) {
	t.Helper()
	return newEnvOn(t, NewMemFS(), p, x, mod)
}

func newEnvOn(t *testing.T, fsys *MemFS, p *plan.Plan, x Extras, mod func(*Options)) (*Engine, *MemFS, *FakeRunner) {
	t.Helper()
	run := &FakeRunner{}
	run.On(`^wg genkey$`, Result{Stdout: "cHJpdmF0ZS1rZXktZm9yLXRlc3Rz\n"})
	run.On(`^wg pubkey$`, Result{Stdout: "cHVibGljLWtleS1mb3ItdGVzdHM=\n"})
	run.On(`^systemctl is-enabled `, Result{Stdout: "disabled\n", Code: 1})
	run.On(`^systemctl is-active `, Result{Stdout: "inactive\n", Code: 3})
	run.On(`^nft list table inet dmz`, Result{Code: 1})
	run.On(`^ip -d -j link show`, Result{Stdout: "[]"})
	run.On(`^ip -j link show`, Result{Stdout: "[]"})
	opt := DefaultOptions()
	opt.ManagePackages = false
	opt.ManageResolvConf = false
	opt.SetOwner = true
	if mod != nil {
		mod(&opt)
	}
	return New(opt, fsys, run, Input{Plan: p, Extras: x}, nil), fsys, run
}

func apply(t *testing.T, e *Engine) *Report {
	t.Helper()
	r, err := e.Apply(context.Background())
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	return r
}

func stub() *plan.Plan {
	p := &plan.Plan{}
	p.AddFile("/etc/dmz/nftables.hold", "hold", plan.Component("hold"), plan.Validate("/usr/bin/nft -c -f %s"))
	p.AddFile("/etc/systemd/network/10-dmz-wan.network", "[Match]\nName=wan0", plan.Component("network"), plan.Notify("reload networkd"))
	p.AddFile("/etc/nftables.conf", "include", plan.Component("firewall"), plan.Notify("reload nftables"), plan.Validate("/usr/bin/nft -c -f %s"))
	p.AddFile("/etc/kea/kea-dhcp4.conf", "{}", plan.Component("dhcp"), plan.Owner("root", "kea"), plan.Mode(0o640), plan.Notify("restart kea"))
	p.AddFile("/etc/dmz/odd.conf", "x", plan.Component("something-new"))
	p.AddService("kea-dhcp4.service", "dhcp", true, "started")
	p.Own("/etc/kea/*.conf", "/etc/systemd/network/*-dmz-*")
	return p
}

// TestConvergesAndIsIdempotent_RAPPLY47: the first apply installs everything and runs handlers; a second changes nothing.
func TestConvergesAndIsIdempotent_RAPPLY47(t *testing.T) {
	e, fsys, run := newEnv(t, stub(), Extras{}, nil)
	r := apply(t, e)
	if len(r.Changes) == 0 {
		t.Fatal("first apply reported no change")
	}
	for _, f := range stub().Files {
		if c, ok := fsys.Content(f.Path); !ok || c != f.Content {
			t.Errorf("%s not installed correctly: %q", f.Path, c)
		}
	}
	if fi, _ := fsys.Lstat("/etc/kea/kea-dhcp4.conf"); fi.Mode != 0o640 || fi.Group != "kea" {
		t.Errorf("kea conf: mode %o group %s", fi.Mode, fi.Group)
	}
	if run.Index("nft -f /etc/dmz/nftables.hold") < 0 {
		t.Error("the hold ruleset was not loaded (R-APPLY-13)")
	}
	// second apply: the table now exists
	e2, _, run2 := newEnvOn(t, fsys, stub(), Extras{}, nil)
	run2.On(`^nft list table inet dmz`, Result{})
	run2.On(`^systemctl is-enabled `, Result{Stdout: "enabled\n"})
	run2.On(`^systemctl is-active `, Result{Stdout: "active\n"})
	run2.On(`^systemctl is-active NetworkManager`, Result{Stdout: "inactive\n", Code: 3})
	run2.On(`^systemctl is-enabled dmz-ha-guard`, Result{Stderr: "Failed to get unit file state: No such file or directory", Code: 1})
	r2 := apply(t, e2)
	if len(r2.Changes) != 0 {
		t.Errorf("second apply changed: %v", r2.Changes)
	}
	for _, c := range []string{"nft -f", "networkctl reload", "systemctl restart"} {
		if len(run2.Ran(c)) != 0 {
			t.Errorf("second apply ran %q: %v", c, run2.Ran(c))
		}
	}
}

// TestTime_RTIME14_ChronyHandler: the component `time` is a known component (not `other`), its file may notify `restart chrony`, and the handler runs
// `systemctl restart chronyd.service` after the daemon-reload of the same flush, and after the dhcp component's flush (the component order of R-APPLY-11).
func TestTime_RTIME14_ChronyHandler(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/chrony.conf", "pool x iburst\n", plan.Component("time"), plan.Notify("restart chrony"))
	p.AddFile("/etc/systemd/system/chronyd.service.d/dmz-time.conf", "[Service]\n", plan.Component("time"), plan.Notify("daemon-reload", "restart chrony"))
	p.AddFile("/etc/kea/kea-dhcp4.conf", "{}", plan.Component("dhcp"), plan.Notify("restart kea"))
	p.AddService("chronyd.service", "time", true, "started")
	if !knownComponents["time"] {
		t.Fatal("time is not a known component")
	}
	e, _, run := newEnv(t, p, Extras{}, nil)
	apply(t, e)
	var got []string
	for _, l := range run.Log {
		for _, k := range []string{"daemon-reload", "restart kea", "restart chronyd.service"} {
			if strings.Contains(l, k) {
				got = append(got, k)
			}
		}
	}
	want := []string{"restart kea", "daemon-reload", "restart chronyd.service"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("handler order %v, want %v", got, want)
	}
	if HandlerImpact("restart chrony") != ImpactControlPlane {
		t.Errorf("impact of restart chrony is %s", HandlerImpact("restart chrony"))
	}
}

// TestHandlerOrder_RAPPLY29: handlers run once each, in the order of the table, whatever the order of notification.
func TestHandlerOrder_RAPPLY29(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/a", "a", plan.Component("dhcp"), plan.Notify("restart kea", "reload networkd", "daemon-reload"))
	p.AddFile("/etc/b", "b", plan.Component("dhcp"), plan.Notify("reload networkd", "reload sysctl"))
	e, _, run := newEnv(t, p, Extras{}, nil)
	apply(t, e)
	var got []string
	for _, l := range run.Log {
		for _, k := range []string{"daemon-reload", "sysctl -e -p /etc/sysctl.d/90-dmz.conf", "networkctl reload", "restart kea"} {
			if strings.Contains(l, k) {
				got = append(got, k)
			}
		}
	}
	want := []string{"daemon-reload", "sysctl -e -p /etc/sysctl.d/90-dmz.conf", "networkctl reload", "restart kea"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("handler order %v, want %v", got, want)
	}
}

// TestValidateFailure_RAPPLY25: a failing validate keeps the old file, the other files are attempted, and (Q-APPLY-8 (3)) the handlers of
// the files that were installed still run.
func TestValidateFailure_RAPPLY25(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/ok1", "new1", plan.Component("dhcp"), plan.Notify("restart kea"))
	p.AddFile("/etc/bad", "new", plan.Component("dhcp"), plan.Validate("badcheck %s"), plan.Notify("restart dnsdist"))
	p.AddFile("/etc/ok2", "new2", plan.Component("dhcp"))
	e, fsys, run := newEnv(t, p, Extras{}, nil)
	fsys.Put("/etc/bad", "old", 0o644)
	run.On(`^sh -c badcheck `, Result{Code: 1, Stderr: "syntax error"})
	_, err := e.Apply(context.Background())
	if err == nil || !strings.Contains(err.Error(), "syntax error") {
		t.Fatalf("err = %v", err)
	}
	if c, _ := fsys.Content("/etc/bad"); c != "old\n" && c != "old" {
		t.Errorf("the failed file was replaced: %q", c)
	}
	if c, ok := fsys.Content("/etc/ok2"); !ok || c != "new2\n" {
		t.Errorf("a file after the failed one was not attempted: %q", c)
	}
	if len(run.Ran("restart kea")) == 0 {
		t.Error("Q-APPLY-8 (3): the handler of a file installed before the failure did not run")
	}
	if len(run.Ran("restart dnsdist")) != 0 {
		t.Error("the handler of the failed file ran")
	}
	for _, f := range fsys.Paths() {
		if strings.Contains(f, ".dmz-tmp-") {
			t.Errorf("temporary file left behind: %s", f)
		}
	}
}

// TestSecret_RAPPLY10_26: the placeholder is replaced before comparing and writing; the secret is checked first.
func TestSecret_RAPPLY10_26(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/keepalived/keepalived.conf", "auth_pass @@HA_SECRET@@\n", plan.Component("ha"), plan.Mode(0o600), plan.Secret())
	x := Extras{HASecretFile: "/etc/dmz/ha/vrrp.secret"}
	e, _, _ := newEnv(t, p, x, nil)
	if _, err := e.Apply(context.Background()); err != nil { // a missing secret holds HA (TestSecret_RAPPLY10_MissingHoldsHAOnly)
		t.Fatalf("missing secret: %v", err)
	}
	e, fsys, _ := newEnv(t, p, x, nil)
	fsys.Put("/etc/dmz/ha/vrrp.secret", "s3cret\n", 0o644)
	if _, err := e.Apply(context.Background()); err == nil || !strings.Contains(err.Error(), "must be owned by root with mode 0600") {
		t.Fatalf("loose mode: %v", err)
	}
	e, fsys, _ = newEnv(t, p, x, nil)
	fsys.Put("/etc/dmz/ha/vrrp.secret", "toolongsecret\n", 0o600)
	if _, err := e.Apply(context.Background()); err == nil || !strings.Contains(err.Error(), "1 to 8 characters") {
		t.Fatalf("too long: %v", err)
	}
	e, fsys, _ = newEnv(t, p, x, nil)
	fsys.Put("/etc/dmz/ha/vrrp.secret", "s3cret\n", 0o600)
	apply(t, e)
	if c, _ := fsys.Content("/etc/keepalived/keepalived.conf"); c != "auth_pass s3cret\n" {
		t.Errorf("secret not substituted: %q", c)
	}
	if run := e.Run.(*FakeRunner); len(run.Ran("s3cret")) != 0 {
		t.Error("the secret appeared in a command")
	}
}

// TestSyncKey_RAPPLY10 checks the sync key rules.
func TestSyncKey_RAPPLY10(t *testing.T) {
	p := &plan.Plan{}
	for _, tc := range []struct {
		mode    uint32
		content string
		want    string
	}{
		{0o644, strings.Repeat("k", 40), "is missing, or is not owned by root with mode 0600"},
		{0o600, "short", "must be at least 32 bytes"},
		{0o400, strings.Repeat("k", 40), ""},
	} {
		e, fsys, _ := newEnv(t, p, Extras{HASyncKeyFile: "/etc/dmz/sync.key"}, nil)
		fsys.Put("/etc/dmz/sync.key", tc.content, tc.mode)
		_, err := e.Apply(context.Background())
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("mode %o %q: err = %v, want %q", tc.mode, tc.content, err, tc.want)
		}
	}
}

// TestStale_RAPPLY41_42: owned files that left the plan are removed; the removal acts on what the file was (Q-APPLY-8 (2)); the VPN
// template is owned (Q-APPLY-8 (4)).
func TestStale_RAPPLY41_42(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/kea/kea-dhcp4.conf", "{}", plan.Component("dhcp"))
	p.Own("/etc/kea/*.conf", "/etc/systemd/network/*-dmz-*", "/etc/sysctl.d/90-dmz.conf", "/etc/systemd/system/dmz-he-update.*", "/etc/dmz/vpn/*.json")
	e, fsys, run := newEnv(t, p, Extras{}, nil)
	fsys.Put("/etc/kea/old.conf", "x", 0o644)
	fsys.Put("/etc/kea/old.conf~", "backup", 0o644)
	fsys.Put("/etc/systemd/network/10-dmz-old.network", "x", 0o644)
	fsys.Put("/etc/sysctl.d/90-dmz.conf", "x", 0o644)
	fsys.Put("/etc/systemd/system/dmz-he-update.timer", "x", 0o644)
	fsys.Put("/etc/systemd/system/dmz-vpn@.service", "x", 0o644)
	fsys.Put("/etc/dmz/vpn/gone.json", "{}", 0o640)
	fsys.Put("/etc/foreign.conf", "x", 0o644)
	apply(t, e)
	for _, gone := range []string{"/etc/kea/old.conf", "/etc/systemd/network/10-dmz-old.network", "/etc/sysctl.d/90-dmz.conf", "/etc/systemd/system/dmz-he-update.timer", "/etc/systemd/system/dmz-vpn@.service", "/etc/dmz/vpn/gone.json"} {
		if _, ok := fsys.Content(gone); ok {
			t.Errorf("%s was not removed", gone)
		}
	}
	for _, kept := range []string{"/etc/kea/old.conf~", "/etc/foreign.conf"} {
		if _, ok := fsys.Content(kept); !ok {
			t.Errorf("%s was removed", kept)
		}
	}
	for _, want := range []string{"systemctl disable --now dmz-vpn@gone.service", "systemctl disable --now dmz-he-update.timer", "networkctl reload", "sysctl -e -p /etc/sysctl.d/90-dmz.conf", "systemctl daemon-reload"} {
		if len(run.Ran(want)) == 0 {
			t.Errorf("missing command %q in %v", want, run.Log)
		}
	}
	if i, j := run.Index("disable --now dmz-vpn@gone"), run.Index("daemon-reload"); i < 0 || j < i {
		t.Errorf("the namespace must be stopped before the reload: %d %d", i, j)
	}
}

// TestHAGuardStopped_QAPPLY8_1: with the guard no longer in the plan it is disabled and stopped.
func TestHAGuardStopped_QAPPLY8_1(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/conntrackd/conntrackd.conf", "x", plan.Component("ha"))
	e, _, run := newEnv(t, p, Extras{}, nil)
	run.Rules = nil
	run.On(`^systemctl is-enabled`, Result{Stdout: "disabled\n", Code: 1})
	run.On(`^systemctl is-active`, Result{Stdout: "inactive\n", Code: 3})
	run.On(`^systemctl is-enabled dmz-ha-guard`, Result{Stdout: "enabled\n"})
	run.On(`^systemctl is-active dmz-ha-guard`, Result{Stdout: "active\n"})
	run.On(`^nft list`, Result{})
	run.On(`^ip`, Result{Stdout: "[]"})
	apply(t, e)
	if len(run.Ran("systemctl disable dmz-ha-guard.service")) == 0 || len(run.Ran("systemctl stop dmz-ha-guard.service")) == 0 {
		t.Errorf("the guard was not stopped and disabled: %v", run.Log)
	}
}

// TestDropsAndManagementBlock_RAPPLY15_16 covers planDrops.
func TestDropsAndManagementBlock_RAPPLY15_16(t *testing.T) {
	live := map[string]liveLink{
		"v10":  {Kind: "vlan", Parent: "eth1", ID: float64(10)},
		"v20":  {Kind: "vlan", Parent: "eth1", ID: float64(20), Master: ""},
		"br0":  {Kind: "bridge"},
		"eth9": {Kind: "", Master: "br0"},
		"he-w": {Kind: "sit", Local: "1.1.1.1", Remote: "2.2.2.2", TTL: float64(255)},
	}
	planned := []VLink{{Name: "v10", Kind: "vlan", Parent: "eth2", ID: 10}, {Name: "v20", Kind: "vlan", Parent: "eth1", ID: 20}, {Name: "he-w", Kind: "sit", Local: "1.1.1.1", Remote: "2.2.2.2", TTL: 64}}
	drops, blocked := planDrops(live, []string{"br0", "v10"}, planned, []string{"eth9"}, false)
	got := []string{}
	for _, d := range drops {
		got = append(got, d.Name+": "+d.Why)
	}
	want := []string{
		"v10: VLAN 10 on eth1, the plan wants VLAN 10 on eth2",
		"br0: no longer in links:",
		"he-w: tunnel 1.1.1.1 -> 2.2.2.2 ttl 255, the plan wants 1.1.1.1 -> 2.2.2.2 ttl 64",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("drops:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(blocked) != 1 || blocked[0] != "br0" {
		t.Errorf("blocked = %v, want [br0] (the master of the management device)", blocked)
	}
	if _, b := planDrops(live, nil, planned, []string{"eth9"}, true); len(b) != 0 {
		t.Errorf("force still blocks: %v", b)
	}
}

// TestManagementBlockFailsBeforeAnyDelete_RAPPLY16 runs the step.
func TestManagementBlockFailsBeforeAnyDelete_RAPPLY16(t *testing.T) {
	e, fsys, run := newEnv(t, &plan.Plan{}, Extras{}, func(o *Options) { o.SSHConnection = "10.0.0.9 5000 10.0.0.1 22" })
	fsys.Put("/etc/systemd/network/05-dmz-link-br0.netdev", "[NetDev]\nName=br0\nKind=bridge\n", 0o644)
	run.Rules = nil
	run.On(`^ip -d -j link show`, Result{Stdout: `[{"ifname":"br0","linkinfo":{"info_kind":"bridge"}},{"ifname":"ens18","master":"br0"}]`})
	run.On(`^ip -j route get 10.0.0.9`, Result{Stdout: `[{"dst":"10.0.0.9","dev":"ens18"}]`})
	run.On(`^nft`, Result{})
	run.On(`^systemctl is-active`, Result{Stdout: "inactive\n", Code: 3})
	run.On(`^systemctl is-enabled`, Result{Stdout: "disabled\n", Code: 1})
	_, err := e.Apply(context.Background())
	if err == nil || !strings.Contains(err.Error(), "this apply would delete br0, the link your management session (ens18) uses") {
		t.Fatalf("err = %v", err)
	}
	if len(run.Ran("ip link del")) != 0 {
		t.Error("a link was deleted")
	}
}

// TestDropRunsAndWaits_RAPPLY15_19: a dropped link is deleted, the stale .netdev removed, the link waited for, sockets restarted.
func TestDropRunsAndWaits_RAPPLY15_19(t *testing.T) {
	x := Extras{VirtualLinks: []VLink{{Name: "v10", Kind: "vlan", Parent: "br1", ID: 10}}}
	e, fsys, run := newEnv(t, &plan.Plan{}, x, nil)
	fsys.Put("/etc/systemd/network/05-dmz-link-v10.netdev", "[NetDev]\nName=v10\n", 0o644)
	fsys.Put("/etc/systemd/network/05-dmz-link-gone.netdev", "[NetDev]\nName=gone\n", 0o644)
	run.Rules = nil
	run.On(`^ip -d -j link show`, Result{Stdout: `[{"ifname":"v10","link":"eth1","linkinfo":{"info_kind":"vlan","info_data":{"id":10}}}]`})
	run.On(`^ip link show v10`, Result{Code: 1}, Result{Code: 1}, Result{})
	run.On(`^ip link del`, Result{})
	run.On(`^ip -j link show`, Result{Stdout: "[]"})
	run.On(`^nft`, Result{})
	run.On(`^systemctl is-active`, Result{Stdout: "inactive\n", Code: 3})
	run.On(`^systemctl is-enabled`, Result{Stdout: "disabled\n", Code: 1})
	apply(t, e)
	if len(run.Ran("ip link del v10")) != 1 {
		t.Errorf("v10 not deleted: %v", run.Log)
	}
	if _, ok := fsys.Content("/etc/systemd/network/05-dmz-link-gone.netdev"); ok {
		t.Error("R-APPLY-17: the .netdev of a link that left the plan was not removed")
	}
	if len(run.Ran("ip link show v10")) != 3 {
		t.Errorf("the link was not waited for until it appeared: %v", run.Ran("ip link show v10"))
	}
	if len(run.Ran("systemctl try-restart kea-dhcp4.service knot-resolver.service dnsdist.service")) != 1 {
		t.Error("R-APPLY-19: no try-restart")
	}
	if len(run.Ran("keepalived.service")) != 0 || len(run.Ran("conntrackd.service")) != 0 {
		t.Errorf("R-APPLY-19 (report-26): v10 is not an interface keepalived or conntrackd binds, yet they were restarted: %v", run.Ran("try-restart"))
	}
}

// TestDropRestartsHADaemons_RAPPLY19: a dropped link that keepalived or conntrackd binds (Extras.HAInterfaces) restarts them too.
func TestDropRestartsHADaemons_RAPPLY19(t *testing.T) {
	x := Extras{VirtualLinks: []VLink{{Name: "v10", Kind: "vlan", Parent: "br1", ID: 10}}, HAInterfaces: []string{"wan0", "lan0", "v20"}}
	e, fsys, run := newEnv(t, &plan.Plan{}, x, nil)
	fsys.Put("/etc/systemd/network/05-dmz-link-v20.netdev", "[NetDev]\nName=v20\n", 0o644)
	run.Rules = nil
	run.On(`^ip -d -j link show`, Result{Stdout: `[{"ifname":"v20","link":"eth1","linkinfo":{"info_kind":"vlan","info_data":{"id":20}}}]`})
	run.On(`^ip link show`, Result{Code: 1}, Result{})
	run.On(`^ip link del`, Result{})
	run.On(`^ip -j link show`, Result{Stdout: "[]"})
	run.On(`^nft`, Result{})
	run.On(`^systemctl is-active`, Result{Stdout: "inactive\n", Code: 3})
	run.On(`^systemctl is-enabled`, Result{Stdout: "disabled\n", Code: 1})
	apply(t, e)
	if len(run.Ran("systemctl try-restart kea-dhcp4.service knot-resolver.service dnsdist.service keepalived.service conntrackd.service")) != 1 {
		t.Errorf("R-APPLY-19: v20 is an HA interface and was dropped, no restart of keepalived and conntrackd: %v", run.Ran("try-restart"))
	}
}

// TestPreflight_RAPPLY21: a missing NIC name fails with the specified text; with rename it is renamed by MAC.
func TestPreflight_RAPPLY21(t *testing.T) {
	x := Extras{Links: []Link{{Name: "wan0", Mac: "aa:bb:cc:dd:ee:01"}, {Name: "lan0", Mac: ""}}}
	e, _, run := newEnv(t, &plan.Plan{}, x, nil)
	run.Rules = nil
	run.On(`^ip -j link show`, Result{Stdout: `[{"ifname":"ens18","address":"aa:bb:cc:dd:ee:01","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"]},{"ifname":"lan0"}]`})
	run.On(`^nft`, Result{})
	run.On(`^ip -d`, Result{Stdout: "[]"})
	run.On(`^systemctl is-active`, Result{Stdout: "inactive\n", Code: 3})
	run.On(`^systemctl is-enabled`, Result{Stdout: "disabled\n", Code: 1})
	_, err := e.Apply(context.Background())
	if err == nil || !strings.HasPrefix(err.Error(), "These interfaces are not named as configured yet:\n  wan0  (MAC aa:bb:cc:dd:ee:01)\nThe .link files are installed") {
		t.Fatalf("err = %v", err)
	}
	e, _, run = newEnv(t, &plan.Plan{}, x, func(o *Options) { o.RenameLinks = true })
	run.Rules = nil
	run.On(`^ip -j link show`, Result{Stdout: `[{"ifname":"ens18","address":"aa:bb:cc:dd:ee:01"},{"ifname":"lan0"}]`}, Result{Stdout: `[{"ifname":"wan0"},{"ifname":"lan0"}]`})
	run.On(`^nft`, Result{})
	run.On(`^ip -d`, Result{Stdout: "[]"})
	run.On(`^systemctl is-active`, Result{Stdout: "inactive\n", Code: 3})
	run.On(`^systemctl is-enabled`, Result{Stdout: "disabled\n", Code: 1})
	apply(t, e)
	found := false
	for _, l := range run.Log {
		if strings.Contains(l, `ens18 wan0`) && strings.Contains(l, "sh -ec") {
			found = true
		}
	}
	if !found {
		t.Errorf("no rename of ens18 to wan0: %v", run.Log)
	}
}

// TestPreflight_RAPPLY21_AnIdleNICIsRenamedWithoutTheOption: report-50. A zone added to a running pair: its NIC is down (nothing uses it), so
// the preflight renames it without dmz_rename_links, and a NIC that is up is still left to the option.
func TestPreflight_RAPPLY21_AnIdleNICIsRenamedWithoutTheOption(t *testing.T) {
	x := Extras{Links: []Link{{Name: "wan0", Mac: "aa:bb:cc:dd:ee:01"}, {Name: "core", Mac: "aa:bb:cc:dd:ee:04"}}}
	e, _, run := newEnv(t, &plan.Plan{}, x, nil)
	run.Rules = nil
	run.On(`^ip -j link show`, Result{Stdout: `[{"ifname":"wan0","address":"aa:bb:cc:dd:ee:01","flags":["UP"]},{"ifname":"eth3","address":"aa:bb:cc:dd:ee:04","flags":["BROADCAST","MULTICAST"]}]`},
		Result{Stdout: `[{"ifname":"wan0","flags":["UP"]},{"ifname":"core","flags":["UP"]}]`})
	run.On(`^nft`, Result{})
	run.On(`^ip -d`, Result{Stdout: "[]"})
	run.On(`^systemctl is-active`, Result{Stdout: "inactive\n", Code: 3})
	run.On(`^systemctl is-enabled`, Result{Stdout: "disabled\n", Code: 1})
	apply(t, e)
	if len(run.Ran("eth3 core")) != 1 || len(run.Ran("networkctl reload")) == 0 {
		t.Errorf("the idle eth3 was not renamed to core: %v", run.Log)
	}
	// a NIC that is up is not renamed without the option
	x = Extras{Links: []Link{{Name: "core", Mac: "aa:bb:cc:dd:ee:04"}}}
	e, _, run = newEnv(t, &plan.Plan{}, x, nil)
	run.Rules = nil
	run.On(`^ip -j link show`, Result{Stdout: `[{"ifname":"eth3","address":"aa:bb:cc:dd:ee:04","flags":["BROADCAST","UP"]}]`})
	run.On(`^nft`, Result{})
	run.On(`^ip -d`, Result{Stdout: "[]"})
	run.On(`^systemctl is-active`, Result{Stdout: "inactive\n", Code: 3})
	run.On(`^systemctl is-enabled`, Result{Stdout: "disabled\n", Code: 1})
	if _, err := e.Apply(context.Background()); err == nil || len(run.Ran("eth3 core")) != 0 {
		t.Errorf("a NIC that is up was renamed without the option: err=%v %v", err, run.Log)
	}
}

// TestCheckMode_RAPPLY45: nothing changes, no validate, no command handlers; the changes are reported with diffs (not for secrets).
func TestCheckMode_RAPPLY45(t *testing.T) {
	e, fsys, run := newEnv(t, stub(), Extras{}, func(o *Options) { o.Check = true })
	fsys.Put("/etc/kea/kea-dhcp4.conf", "old", 0o640)
	r := apply(t, e)
	if len(fsys.Paths()) != 1 {
		t.Errorf("check mode wrote files: %v", fsys.Paths())
	}
	if len(r.Changes) == 0 || r.Diffs["/etc/kea/kea-dhcp4.conf"] == "" {
		t.Errorf("no report or diff: %v", r)
	}
	for _, c := range []string{"nft -c", "nft -f", "networkctl", "systemctl restart", "systemctl start", "systemctl enable"} {
		if len(run.Ran(c)) != 0 {
			t.Errorf("check mode ran %q", c)
		}
	}
}

// TestTags_RAPPLY46: a selection runs only its steps plus the always ones.
func TestTags_RAPPLY46(t *testing.T) {
	e, fsys, _ := newEnv(t, stub(), Extras{}, func(o *Options) { o.Tags = []string{"dhcp"} })
	apply(t, e)
	if _, ok := fsys.Content("/etc/kea/kea-dhcp4.conf"); !ok {
		t.Error("the dhcp file was not installed")
	}
	if _, ok := fsys.Content("/etc/systemd/network/10-dmz-wan.network"); ok {
		t.Error("a network file was installed under --tags dhcp")
	}
	if _, ok := fsys.Content("/etc/dmz/odd.conf"); !ok {
		t.Error("the 'other' component must run with any selection")
	}
}

// TestDNSReload_RAPPLY30: reload dnsdist succeeds quietly when not running and fails unless the output says reloaded.
func TestDNSReload_RAPPLY30(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/dmz/dns-overrides.lua", "x", plan.Component("dns"), plan.Notify("reload dnsdist"))
	e, _, run := newEnv(t, p, Extras{}, nil)
	apply(t, e)
	if len(run.Ran("dmzReload")) != 0 {
		t.Error("the console was called while dnsdist is not running")
	}
	e, _, run = newEnv(t, p, Extras{}, nil)
	run.On(`^systemctl is-active --quiet dnsdist`, Result{})
	run.On(`^dnsdist -C`, Result{Stdout: "error: bad lua\n"})
	if _, err := e.Apply(context.Background()); err == nil {
		t.Error("an error answer from dmzReload must fail the handler")
	}
}

// TestConsoleKeyRestartsDnsdist_RAPPLY36: dnsdist.conf opens the console only when the key file exists as dnsdist starts, so a key created now needs a restart: without
// one a dnsdist that came up before the key has no console and the reload handler is refused (rig run 220, after a rollback had started dnsdist without the key).
// A restart has read the data, so the reload that would follow it is not run (the console is not open the moment the restart returns).
func TestConsoleKeyRestartsDnsdist_RAPPLY36(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/dmz/dns-overrides.lua", "x", plan.Component("dns"), plan.Notify("reload dnsdist"))
	e, _, run := newEnv(t, p, Extras{DNSEnabled: true}, nil)
	run.On(`^systemctl is-active --quiet dnsdist`, Result{})
	run.On(`^dnsdist -C`, Result{Stdout: "", Stderr: "connecting socket to 127.0.0.1:5199: Connection refused", Code: 1})
	if _, err := e.Apply(context.Background()); err != nil {
		t.Fatalf("a new key with a running dnsdist failed the apply: %v", err)
	}
	if len(run.Ran("systemctl restart dnsdist.service")) != 1 {
		t.Errorf("a new console key must restart dnsdist: %v", run.Ran("dnsdist"))
	}
	if len(run.Ran("dnsdist -C")) != 0 {
		t.Errorf("the reload ran after the restart: %v", run.Ran("dnsdist -C"))
	}
	// the key already there: nothing restarts
	fsys := NewMemFS()
	fsys.Put("/etc/dmz/dns-console.key", "k", 0o600)
	e, _, run = newEnvOn(t, fsys, p, Extras{DNSEnabled: true}, nil)
	apply(t, e)
	if len(run.Ran("systemctl restart dnsdist.service")) != 0 {
		t.Errorf("an existing key restarted dnsdist: %v", run.Ran("restart dnsdist"))
	}
}

// TestResolvConf_RAPPLY40 writes the file for the local resolver, and for wan_dns without one.
func TestResolvConf_RAPPLY40(t *testing.T) {
	x := Extras{WanDNS: []string{"9.9.9.9", "1.1.1.1"}}
	e, fsys, run := newEnv(t, &plan.Plan{}, x, func(o *Options) { o.ManageResolvConf = true })
	fsys.Put("/etc/resolv.conf", "old", 0o644)
	apply(t, e)
	if c, _ := fsys.Content("/etc/resolv.conf"); c != "# Managed by dmzd\nnameserver 9.9.9.9\nnameserver 1.1.1.1\n" {
		t.Errorf("resolv.conf = %q", c)
	}
	if len(run.Ran("disable systemd-resolved.service")) != 0 && len(run.Ran("is-enabled systemd-resolved")) == 0 {
		t.Error("resolved not handled")
	}
	x = Extras{DNSEnabled: true}
	e, fsys, run = newEnv(t, &plan.Plan{}, x, func(o *Options) { o.ManageResolvConf = true })
	fsys.Put("/etc/resolv.conf", "old", 0o644)
	run.On(`^systemctl is-active dnsdist`, Result{Stdout: "active\n"})
	apply(t, e)
	if c, _ := fsys.Content("/etc/resolv.conf"); c != "# Managed by dmzd\nnameserver 127.0.0.1\n" {
		t.Errorf("resolv.conf with dnsdist = %q", c)
	}
	e, fsys, _ = newEnv(t, &plan.Plan{}, Extras{DNSEnabled: true}, func(o *Options) { o.ManageResolvConf = true })
	fsys.Put("/etc/resolv.conf", "old", 0o644)
	apply(t, e)
	if c, _ := fsys.Content("/etc/resolv.conf"); c != "old" {
		t.Errorf("resolv.conf changed while dnsdist is down: %q", c)
	}
}

// TestKeysAndRuntimeFiles_RAPPLY35_37 covers WireGuard keys, the track file and the console key.
func TestKeysAndRuntimeFiles_RAPPLY35_37(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/dmz/vpn/r.json", "{}", plan.Component("vpn"), plan.Notify("vpn:r"))
	p.AddFile("/etc/keepalived/x", "x", plan.Component("ha"))
	p.AddFile("/etc/dnsdist.conf", "x", plan.Component("dns"))
	e, fsys, run := newEnv(t, p, Extras{Tunnels: []string{"wgr0"}, DNSEnabled: true}, nil)
	apply(t, e)
	if len(run.Ran("wg genkey")) != 1 || len(run.Ran("wg pubkey")) != 1 {
		t.Errorf("keys: %v", run.Log)
	}
	if c, _ := fsys.Content("/etc/dmz/wg/wgr0/private.key"); c != "cHJpdmF0ZS1rZXktZm9yLXRlc3Rz\n" {
		t.Errorf("private key %q", c)
	}
	if fi, _ := fsys.Lstat("/etc/dmz/wg/wgr0/private.key"); fi.Mode != 0o600 {
		t.Errorf("private key mode %o", fi.Mode)
	}
	for _, c := range run.Log { // R-SEC-16: no key path goes through a shell
		if strings.Contains(c, "sh -c") && strings.Contains(c, "private.key") {
			t.Errorf("a shell touched a key: %s", c)
		}
	}
	if fi, _ := fsys.Lstat("/etc/dmz/wg/wgr0"); fi.Mode != 0o700 {
		t.Errorf("key dir mode %o", fi.Mode)
	}
	if c, _ := fsys.Content("/run/dmz/ha.maint"); c != "0\n" {
		t.Errorf("track file %q", c)
	}
	if len(run.Ran("openssl rand -base64 32")) != 1 {
		t.Error("console key not created")
	}
	if len(run.Ran("systemctl reload-or-restart dmz-vpn@r.service")) != 1 {
		t.Errorf("vpn namespace not reloaded: %v", run.Log)
	}
}

// TestPlatformAndConflict: R-APPLY-3 and R-APPLY-14.
func TestPlatformAndConflict(t *testing.T) {
	e, _, _ := newEnv(t, &plan.Plan{}, Extras{}, func(o *Options) { o.ManagePackages = true; o.OSFamily = "Gentoo" })
	if _, err := e.Apply(context.Background()); err == nil || !strings.Contains(err.Error(), "dmz supports Arch Linux, Fedora and Debian only") {
		t.Errorf("platform: %v", err)
	}
	e, _, run := newEnv(t, &plan.Plan{}, Extras{}, nil)
	run.On(`^systemctl is-active NetworkManager`, Result{Stdout: "active\n"})
	if _, err := e.Apply(context.Background()); err == nil || !strings.Contains(err.Error(), "Another network manager is active") {
		t.Errorf("conflict: %v", err)
	}
}

// TestPackages_RAPPLY43 installs only what pacman -T reports missing.
func TestPackages_RAPPLY43(t *testing.T) {
	p := &plan.Plan{Packages: []string{"kea", "nftables"}}
	e, _, run := newEnv(t, p, Extras{}, func(o *Options) { o.ManagePackages = true })
	run.On(`^pacman -T `, Result{Stdout: "kea\n", Code: 127})
	apply(t, e)
	if got := run.Ran("pacman -T"); len(got) != 1 || got[0] != "pacman -T nftables iproute2 python-yaml kea" {
		t.Errorf("pacman -T: %v", got)
	}
	if len(run.Ran("pacman -S --needed --noconfirm kea")) != 1 {
		t.Errorf("install: %v", run.Log)
	}
}

// TestAdminKeys creates the overlay's keys once: genkey and pubkey for each path, none on a second apply.
func TestAdminKeys(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/systemd/network/06-dmz-wgadm-lan.netdev", "x", plan.Component("network"))
	e, fsys, run := newEnv(t, p, Extras{AdminKeys: []string{"/etc/dmz/admin/overlay.key"}}, nil)
	apply(t, e)
	if len(run.Ran("wg genkey")) != 1 || len(run.Ran("wg pubkey")) != 1 {
		t.Errorf("keys: %v", run.Log)
	}
	if fi, _ := fsys.Lstat("/etc/dmz/admin/overlay.key"); fi.Mode != 0o640 {
		t.Errorf("admin key mode %o", fi.Mode)
	}
	if c, _ := fsys.Content("/etc/dmz/admin/overlay.pub"); c != "cHVibGljLWtleS1mb3ItdGVzdHM=\n" {
		t.Errorf("public key %q", c)
	}
	if fi, _ := fsys.Lstat("/etc/dmz/admin"); fi.Mode != 0o750 {
		t.Errorf("key dir mode %o", fi.Mode)
	}
}

// TestAdminKeys_ROVL2_AdoptsTheLanKey is the migration of Q-OVL-1 (report-79): a node that has only the lan path's key of an older dmzd keeps its overlay
// identity. The lan key's bytes become the node key, no key is generated, the old file stays, and a second apply changes nothing.
func TestAdminKeys_ROVL2_AdoptsTheLanKey(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/systemd/network/06-dmz-wgadm-lan.netdev", "x", plan.Component("network"))
	fsys := NewMemFS()
	fsys.Put("/etc/dmz/admin/wgadm-lan.key", "b2xkLWxhbi1rZXk=\n", 0o640)
	fsys.Put("/etc/dmz/admin/wgadm-lan.pub", "b2xkLWxhbi1wdWI=\n", 0o644)
	e, _, run := newEnvOn(t, fsys, p, Extras{AdminKeys: []string{"/etc/dmz/admin/overlay.key"}}, nil)
	r := apply(t, e)
	if n := len(run.Ran("wg genkey")); n != 0 {
		t.Errorf("a key was generated (%d): the node's overlay identity changed", n)
	}
	if c, _ := fsys.Content("/etc/dmz/admin/overlay.key"); c != "b2xkLWxhbi1rZXk=\n" {
		t.Errorf("node key %q, want the lan key's bytes", c)
	}
	if fi, _ := fsys.Lstat("/etc/dmz/admin/overlay.key"); fi.Mode != 0o640 {
		t.Errorf("node key mode %o", fi.Mode)
	}
	if _, ok := fsys.Content("/etc/dmz/admin/wgadm-lan.key"); !ok {
		t.Error("the old lan key was removed: a rollback to an older rendering would not find it")
	}
	if !strings.Contains(strings.Join(r.Changes, "\n"), "adopted the lan path's key /etc/dmz/admin/wgadm-lan.key as the node's admin overlay key /etc/dmz/admin/overlay.key") {
		t.Errorf("the adoption is not reported: %v", r.Changes)
	}
	e2, _, run2 := newEnvOn(t, fsys, p, Extras{AdminKeys: []string{"/etc/dmz/admin/overlay.key"}}, nil)
	r2 := apply(t, e2)
	if len(run2.Ran("wg genkey")) != 0 || strings.Contains(strings.Join(r2.Changes, "\n"), "admin overlay key") {
		t.Errorf("a second apply touched the key: %v", r2.Changes)
	}
}

// TestLinkOverlayKey_QHA9 copies the pair key for networkd once and again when the pair key changed.
func TestLinkOverlayKey_QHA9(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/systemd/network/07-dmz-wgha.netdev", "x", plan.Component("network"))
	fsys := NewMemFS()
	if err := fsys.MkdirAll("/var/lib/dmz/ha"); err != nil {
		t.Fatal(err)
	}
	_ = fsys.WriteFile("/var/lib/dmz/ha/pair.key", []byte("KEY1\n"), 0o600)
	fsys.Groups["systemd-network"] = true
	e, fsys, _ := newEnvOn(t, fsys, p, Extras{LinkOverlayKey: "/var/lib/dmz/ha/pair.key"}, nil)
	apply(t, e)
	got, err := fsys.ReadFile("/etc/dmz/ha/wgha0.key")
	if err != nil || string(got) != "KEY1\n" {
		t.Fatalf("key copy %q %v", got, err)
	}
	if fi, _ := fsys.Lstat("/etc/dmz/ha/wgha0.key"); fi.Mode != 0o640 {
		t.Errorf("mode %o", fi.Mode)
	}
	// networkd (user systemd-network) must traverse the key directory (run 106: wgha0 was never created)
	if fi, _ := fsys.Lstat("/etc/dmz/ha"); e.Opt.SetOwner && fi.Group != "systemd-network" {
		t.Errorf("key dir group %q", fi.Group)
	}
	_ = fsys.WriteFile("/var/lib/dmz/ha/pair.key", []byte("KEY2\n"), 0o600)
	e, fsys, _ = newEnvOn(t, fsys, p, Extras{LinkOverlayKey: "/var/lib/dmz/ha/pair.key"}, nil)
	apply(t, e)
	if got, _ := fsys.ReadFile("/etc/dmz/ha/wgha0.key"); string(got) != "KEY2\n" {
		t.Errorf("not refreshed: %q", got)
	}
}

// R-RTG-1: BIRD's main configuration is the operator's. A first apply on a node that has none must not fail on the reload handler (BIRD cannot start without it): it says
// what to do and goes on; with a main config, or a BIRD that runs, the reload runs as before (rig run 469).
func TestBirdReload_RRTG1_NoMainConfig(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/bird/dmz-routing.conf", "x", plan.Component("bird"), plan.Notify("reload bird"))
	e, _, run := newEnv(t, p, Extras{}, nil)
	var out strings.Builder
	e.Out = &out
	run.On(`^systemctl is-active --quiet bird\.service`, Result{Code: 3})
	apply(t, e)
	if len(run.Ran("systemctl reload-or-restart bird.service")) != 0 {
		t.Errorf("BIRD must not be started without a main config: %v", run.Ran("bird"))
	}
	if !strings.Contains(out.String(), "no main configuration (/etc/bird.conf)") {
		t.Errorf("the apply must say what to do: %q", out.String())
	}
	fsys := NewMemFS()
	fsys.Put("/etc/bird.conf", "router id 1.1.1.1;\n", 0o644)
	e, _, run = newEnvOn(t, fsys, p, Extras{}, nil)
	run.On(`^systemctl is-active --quiet bird\.service`, Result{Code: 3})
	apply(t, e)
	if len(run.Ran("systemctl reload-or-restart bird.service")) != 1 {
		t.Errorf("with a main config BIRD is reloaded or started: %v", run.Ran("bird"))
	}
	e, _, run = newEnv(t, p, Extras{}, nil)
	run.On(`^systemctl is-active --quiet bird\.service`, Result{})
	apply(t, e)
	if len(run.Ran("systemctl reload-or-restart bird.service")) != 1 {
		t.Errorf("a running BIRD is reloaded: %v", run.Ran("bird"))
	}
}

// R-RTG-11: when dmzd owns BIRD's main configuration (routing: without a bird: block) the apply links /etc/bird.conf to it, keeps an operator's own /etc/bird.conf as
// /etc/bird.conf.dmz-orig the first time, and reloads BIRD.
func TestBirdNativeLink_RRTG11(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/bird/dmz-bird.conf", "router id 1.1.1.1;\n", plan.Component("bird"), plan.Notify("reload bird"))
	fsys := NewMemFS()
	fsys.Put("/etc/bird.conf", "# the operator's own\n", 0o644)
	e, _, run := newEnvOn(t, fsys, p, Extras{BirdConfigFile: "/etc/bird/dmz-bird.conf"}, nil)
	run.On(`^systemctl is-active --quiet bird\.service`, Result{Code: 3})
	apply(t, e)
	if tgt, err := fsys.Readlink("/etc/bird.conf"); err != nil || tgt != "/etc/bird/dmz-bird.conf" {
		t.Errorf("/etc/bird.conf must link to the native file: %q %v", tgt, err)
	}
	if got, ok := fsys.Content("/etc/bird.conf.dmz-orig"); !ok || !strings.Contains(got, "the operator's own") {
		t.Errorf("the operator's file is kept: %q %v", got, ok)
	}
	if len(run.Ran("systemctl reload-or-restart bird.service")) != 1 {
		t.Errorf("BIRD is started or reloaded: %v", run.Ran("bird"))
	}
}

// R-BGP-2 (Q-RTG-6, report-91): dmzd owns bird.service while /etc/bird.conf links to its native main file; dropping routing: stops and disables the unit,
// removes the link and restores the operator's file kept as .dmz-orig.
func TestBird_RBGP2_NativeBirdIsStoppedWhenRoutingIsDropped(t *testing.T) {
	fsys := NewMemFS()
	fsys.Put("/etc/bird/dmz-bird.conf", "router id 1.1.1.1;\n", 0o644)
	fsys.Put("/etc/bird.conf.dmz-orig", "# the operator's own\n", 0o644)
	if err := fsys.Symlink("/etc/bird/dmz-bird.conf", "/etc/bird.conf"); err != nil {
		t.Fatal(err)
	}
	e, _, run := newEnvOn(t, fsys, &plan.Plan{}, Extras{}, nil)
	apply(t, e)
	if len(run.Ran("systemctl disable --now bird.service")) != 1 {
		t.Errorf("bird.service must be stopped and disabled: %v", run.Ran("bird"))
	}
	if len(run.Ran("systemctl reset-failed bird.service")) != 1 { // report-91 follow-up: a unit that had failed stays failed after disable --now
		t.Errorf("bird.service's failed state must be cleared: %v", run.Ran("bird"))
	}
	if got, ok := fsys.Content("/etc/bird.conf"); !ok || !strings.Contains(got, "the operator's own") {
		t.Errorf("/etc/bird.conf must be the operator's file again: %q %v", got, ok)
	}
	if _, err := fsys.Readlink("/etc/bird.conf"); err == nil {
		t.Errorf("the link must be gone")
	}
}

// R-BGP-2: an operator's BIRD (a regular /etc/bird.conf, or a link to a file that is not dmzd's) is never stopped, disabled or unlinked.
func TestBird_RBGP2_OperatorsBirdIsLeftAlone(t *testing.T) {
	for name, setup := range map[string]func(*MemFS){
		"regular file": func(f *MemFS) { f.Put("/etc/bird.conf", "# mine\n", 0o644) },
		"other link": func(f *MemFS) {
			f.Put("/srv/bird.conf", "# mine\n", 0o644)
			_ = f.Symlink("/srv/bird.conf", "/etc/bird.conf")
		},
	} {
		t.Run(name, func(t *testing.T) {
			fsys := NewMemFS()
			setup(fsys)
			e, _, run := newEnvOn(t, fsys, &plan.Plan{}, Extras{}, nil)
			apply(t, e)
			if len(run.Ran("bird.service")) != 0 {
				t.Errorf("the operator's BIRD is not touched: %v", run.Ran("bird"))
			}
			if _, err := fsys.Lstat("/etc/bird.conf"); err != nil {
				t.Errorf("/etc/bird.conf stays: %v", err)
			}
		})
	}
}

// TestFreePort53_RAPPLY39_BeforeDnsdistStarts: the systemd-resolved stub is freed before the flush whose `restart dnsdist` starts dnsdist on the
// wildcard. After it, dnsdist failed with "binding socket to 0.0.0.0:53: Address already in use" whenever resolved (socket-activated) was running again
// (local KVM test V9, 2026-11-22).
func TestFreePort53_RAPPLY39_BeforeDnsdistStarts(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/dnsdist.conf", "x", plan.Component("dns"), plan.Notify("restart dnsdist"))
	e, _, run := newEnv(t, p, Extras{DNSEnabled: true}, nil)
	apply(t, e)
	free, start := run.Index("127\\.0\\.0\\.5[34]"), run.Index("systemctl restart dnsdist.service")
	if free < 0 || start < 0 || free > start {
		t.Errorf("port 53 must be freed (at %d) before dnsdist is restarted (at %d):\n%s", free, start, strings.Join(run.Log, "\n"))
	}
}

// TestCheck_RAPPLY45_AUnitThePlanInstallsIsNotMissing: in check mode a unit whose file this apply installs does not exist yet; it is a change, not "could not
// find the requested service" (local KVM test V9, 2026-11-22: dns.register_leases brings dmz-dnsnames.service, and the daemon's apply, which starts with
// this check, failed every first apply with lease names). A unit nothing installs is still an error.
func TestCheck_RAPPLY45_AUnitThePlanInstallsIsNotMissing(t *testing.T) {
	started := "started"
	p := &plan.Plan{}
	p.AddFile("/etc/systemd/system/dmz-dnsnames.service", "[Service]\n", plan.Component("dns"))
	p.Services = append(p.Services, plan.Service{Name: "dmz-dnsnames.service", Component: "dns", Enabled: true, State: &started})
	e, _, run := newEnv(t, p, Extras{}, nil)
	e.Opt.Check = true
	run.On(`^systemctl is-enabled dmz-dnsnames.service`, Result{Stderr: "Failed to get unit file state for dmz-dnsnames.service: No such file or directory", Code: 1})
	rep, err := e.Apply(context.Background())
	if err != nil {
		t.Fatalf("check mode refused a unit the plan installs: %v", err)
	}
	if !strings.Contains(strings.Join(rep.Changes, "\n"), "would start dmz-dnsnames.service") {
		t.Errorf("the start is reported: %v", rep.Changes)
	}
	q := &plan.Plan{}
	q.Services = append(q.Services, plan.Service{Name: "nothing.service", Component: "dns", Enabled: true, State: &started})
	e, _, run = newEnv(t, q, Extras{}, nil)
	e.Opt.Check = true
	run.On(`^systemctl is-enabled nothing.service`, Result{Stderr: "Failed to get unit file state for nothing.service: No such file or directory", Code: 1})
	if _, err := e.Apply(context.Background()); err == nil {
		t.Error("a unit nothing installs is still missing")
	}
}

// TestCheck_RAPPLY45_Report125_AnInstanceOfATemplateThePlanInstalls: the plan brings dmz-vpn@.service and starts dmz-vpn@ipsec.service; on a node that never
// had the template the instance does not exist yet, and check mode reports it as a change (rig-fed pair run 1561: the daemon's check refused the first
// apply with an IPsec namespace, "Could not find the requested service dmz-vpn@ipsec.service"). An instance of a template nothing installs is still missing.
func TestCheck_RAPPLY45_Report125_AnInstanceOfATemplateThePlanInstalls(t *testing.T) {
	started := "started"
	for _, tc := range []struct {
		name     string
		template bool
	}{{"the plan brings the template", true}, {"nothing brings it", false}} {
		t.Run(tc.name, func(t *testing.T) {
			p := &plan.Plan{}
			if tc.template {
				p.AddFile("/etc/systemd/system/dmz-vpn@.service", "[Service]\n", plan.Component("vpn"))
			}
			p.Services = append(p.Services, plan.Service{Name: "dmz-vpn@ipsec.service", Component: "vpn", Enabled: true, State: &started})
			e, _, run := newEnv(t, p, Extras{}, nil)
			e.Opt.Check = true
			run.On(`^systemctl is-enabled dmz-vpn@ipsec.service`, Result{Stderr: "Failed to get unit file state for dmz-vpn@ipsec.service: No such file or directory", Code: 1})
			rep, err := e.Apply(context.Background())
			if tc.template && err != nil {
				t.Fatalf("check mode refused an instance of a template the plan installs: %v", err)
			}
			if !tc.template && err == nil {
				t.Fatal("an instance of a template nothing installs is still missing")
			}
			if tc.template && !strings.Contains(strings.Join(rep.Changes, "\n"), "would start dmz-vpn@ipsec.service") {
				t.Errorf("the start is reported: %v", rep.Changes)
			}
		})
	}
}

// TestReloadSysctl_RAPPLY6_OnlyDmzdsOwnFile: the handler applies 90-dmz.conf alone. `sysctl --system` re-applies every sysctl file, and inside
// dmzd.service's private mount namespace the kernel refuses the distribution's coredump pipe (kernel.core_pattern): every daemon apply that changed
// sysctl failed (report-48, local KVM test V13, the standalone-to-pair conversion).
func TestReloadSysctl_RAPPLY6_OnlyDmzdsOwnFile(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/sysctl.d/90-dmz.conf", "net.ipv4.ip_forward = 1\n", plan.Component("network"), plan.Notify("reload sysctl"))
	e, _, run := newEnv(t, p, Extras{}, nil)
	apply(t, e)
	if len(run.Ran("sysctl -e -p /etc/sysctl.d/90-dmz.conf")) != 1 || len(run.Ran("sysctl --system")) != 0 {
		t.Errorf("reload sysctl must apply only 90-dmz.conf: %v", run.Ran("sysctl"))
	}
}

// TestUnsetSecrets_RAPPLY63_WarnNeverFail: every referenced secret that is missing or empty is a non-fatal warning with the command that sets it; the apply
// still succeeds (owner 2026-12-06: a warning for a few versions); a set secret says nothing.
func TestUnsetSecrets_RAPPLY63_WarnNeverFail(t *testing.T) {
	p := &plan.Plan{}
	x := Extras{Secrets: []secretfiles.Ref{
		{Path: "/etc/dmz/he/update.secret", Key: "wan.ipv6.tunnel.update.password_file", Purpose: "the HE tunnel update"},
		{Path: "/etc/dmz/ddns/cf.secret", Key: "ddns[0].secret_file", Purpose: "DynDNS", Kind: "token"},
		{Path: "/etc/dmz/ok.secret", Key: "x", Purpose: "ok"},
	}}
	e, fsys, _ := newEnv(t, p, x, nil)
	fsys.Put("/etc/dmz/ddns/cf.secret", "\n", 0o600)
	fsys.Put("/etc/dmz/ok.secret", "value\n", 0o600)
	rep, err := e.Apply(context.Background())
	if err != nil {
		t.Fatalf("an unset secret must not fail the apply: %v", err)
	}
	all := strings.Join(rep.NonFatal, "\n")
	for _, want := range []string{"secret /etc/dmz/he/update.secret (wan.ipv6.tunnel.update.password_file) is missing", "dmzctl secret set /etc/dmz/he/update.secret",
		"secret /etc/dmz/ddns/cf.secret (ddns[0].secret_file) is empty", "dmzctl secret generate /etc/dmz/ddns/cf.secret --kind token"} {
		if !strings.Contains(all, want) {
			t.Errorf("the warnings lack %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, "ok.secret") {
		t.Errorf("a set secret warned:\n%s", all)
	}
}

// R-APPLY-63: the pair's own secrets are not "for later": their warning says HA is held without them, the others keep the plain wording.
func TestUnsetSecrets_RAPPLY63_HASecretsSayHAIsHeld(t *testing.T) {
	for _, tc := range []struct {
		key, want, not string
	}{
		{"ha.auth_pass_file", "HA is held until it is there", "an error later"},
		{"ha.sync_key_file", "HA is held until it is there", "an error later"},
		{"ddns[0].secret_file", "a warning in this release, an error later", "HA is held"},
	} {
		e, _, _ := newEnv(t, &plan.Plan{}, Extras{Secrets: []secretfiles.Ref{{Path: "/etc/dmz/x.secret", Key: tc.key, Purpose: "x"}}}, nil)
		e.warnUnsetSecrets()
		all := strings.Join(e.report.NonFatal, "\n")
		if !strings.Contains(all, tc.want) || strings.Contains(all, tc.not) {
			t.Errorf("%s: want %q and not %q in:\n%s", tc.key, tc.want, tc.not, all)
		}
	}
}

// R-APPLY-10, report-115: a missing HA secret or sync key holds the ha component only. The network files (the HA NIC's address among them) and the
// firewall are installed, keepalived's file is not written (never with an empty secret), its unit is not started, and the report says how to finish.
// A present but unsafe secret still refuses the whole apply.
func TestSecret_RAPPLY10_MissingHoldsHAOnly(t *testing.T) {
	mk := func() *plan.Plan {
		p := &plan.Plan{}
		p.AddFile("/etc/systemd/network/10-dmz-ha0.network", "[Match]\nName=ha0\n", plan.Component("network"))
		p.AddFile("/etc/nftables.conf", "flush ruleset\n", plan.Component("firewall"))
		p.AddFile("/etc/keepalived/keepalived.conf", "auth_pass @@HA_SECRET@@\n", plan.Component("ha"), plan.Mode(0o600), plan.Secret())
		p.AddService("keepalived.service", "ha", true, "started")
		return p
	}
	for _, tc := range []struct {
		name    string
		secret  bool
		syncKey bool
		held    string
	}{
		{"no secrets", false, false, "/etc/dmz/ha/vrrp.secret and /etc/dmz/ha/sync.key missing"},
		{"no sync key", true, false, "/etc/dmz/ha/sync.key missing"},
		{"no vrrp secret", false, true, "/etc/dmz/ha/vrrp.secret missing"},
		{"both there", true, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := Extras{HASecretFile: "/etc/dmz/ha/vrrp.secret", HASyncKeyFile: "/etc/dmz/ha/sync.key"}
			e, fsys, run := newEnv(t, mk(), x, nil)
			if tc.secret {
				fsys.Put("/etc/dmz/ha/vrrp.secret", "s3cret\n", 0o600)
			}
			if tc.syncKey {
				fsys.Put("/etc/dmz/ha/sync.key", strings.Repeat("k", 40), 0o600)
			}
			rep, err := e.Apply(context.Background())
			if err != nil {
				t.Fatalf("apply: %v", err)
			}
			if _, ok := fsys.Content("/etc/systemd/network/10-dmz-ha0.network"); !ok {
				t.Error("the HA NIC's network file was not written")
			}
			if _, ok := fsys.Content("/etc/nftables.conf"); !ok {
				t.Error("the firewall was not written")
			}
			ka, kok := fsys.Content("/etc/keepalived/keepalived.conf")
			started := false
			for _, c := range run.Ran("keepalived") {
				started = started || strings.Contains(c, "systemctl start") || strings.Contains(c, "systemctl enable") || strings.Contains(c, "systemctl restart")
			}
			if tc.held == "" && !started {
				t.Errorf("keepalived not started with both secrets: %v", run.Log)
			}
			all := strings.Join(rep.NonFatal, "\n")
			if tc.held != "" {
				if kok {
					t.Errorf("keepalived.conf written while held: %q", ka)
				}
				if started {
					t.Error("keepalived started while held")
				}
				for _, w := range []string{"HA held: " + tc.held, "--join TOKEN", "--primary ADDR"} {
					if !strings.Contains(all, w) {
						t.Errorf("missing %q in:\n%s", w, all)
					}
				}
			} else if ka != "auth_pass s3cret\n" || strings.Contains(all, "HA held") {
				t.Errorf("not held, yet keepalived.conf = %q, report:\n%s", ka, all)
			}
		})
	}
	// present but unsafe: the whole apply refuses, nothing is written
	e, fsys, _ := newEnv(t, mk(), Extras{HASecretFile: "/etc/dmz/ha/vrrp.secret"}, nil)
	fsys.Put("/etc/dmz/ha/vrrp.secret", "s3cret\n", 0o644)
	if _, err := e.Apply(context.Background()); err == nil || !strings.Contains(err.Error(), "mode 0600") {
		t.Fatalf("unsafe secret: %v", err)
	}
	if _, ok := fsys.Content("/etc/systemd/network/10-dmz-ha0.network"); ok {
		t.Error("a file was written although the apply refused")
	}
}

// TestNewLinkWaited_RAPPLY18: a virtual link new in this apply (nothing dropped) is waited for before the dhcp component, whose validator
// (kea-dhcp4 -t) refuses an interface that does not exist yet (rig-1 run 1421).
func TestNewLinkWaited_RAPPLY18(t *testing.T) {
	x := Extras{VirtualLinks: []VLink{{Name: "v20", Kind: "vlan", Parent: "lan0", ID: 20}}}
	e, _, run := newEnv(t, &plan.Plan{}, x, nil)
	run.Rules = nil
	run.On(`^ip -d -j link show`, Result{Stdout: "[]"})
	run.On(`^ip link show v20`, Result{Code: 1}, Result{Code: 1}, Result{})
	run.On(`^ip -j link show`, Result{Stdout: "[]"})
	run.On(`^nft`, Result{})
	run.On(`^systemctl is-active`, Result{Stdout: "inactive\n", Code: 3})
	run.On(`^systemctl is-enabled`, Result{Stdout: "disabled\n", Code: 1})
	apply(t, e)
	if n := len(run.Ran("ip link show v20")); n != 3 {
		t.Errorf("the new link was not waited for until it appeared: %d looks: %v", n, run.Log)
	}
	if len(run.Ran("try-restart")) != 0 {
		t.Errorf("nothing was dropped, yet services were restarted: %v", run.Ran("try-restart"))
	}
}
