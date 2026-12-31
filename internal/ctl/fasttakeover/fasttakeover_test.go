// SPDX-License-Identifier: GPL-2.0-only

package fasttakeover

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/host"
	"git.ashbyte.com/Firewallers/dmzd/internal/journal"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

const (
	nicsStatic = `[
 {"ifname":"lo","link_type":"loopback","address":"00:00:00:00:00:00","operstate":"UNKNOWN","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},
 {"ifname":"enp1s0","link_type":"ether","address":"AA:BB:CC:00:00:01","operstate":"UP","addr_info":[{"family":"inet","local":"203.0.113.2","prefixlen":29}]},
 {"ifname":"enp2s0","link_type":"ether","address":"aa:bb:cc:00:00:02","operstate":"UP","addr_info":[]}
]`
	nicsDHCP = `[
 {"ifname":"enp1s0","link_type":"ether","address":"aa:bb:cc:00:00:01","operstate":"UP","addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":24,"dynamic":true}]},
 {"ifname":"enp2s0","link_type":"ether","address":"aa:bb:cc:00:00:02","operstate":"UP","addr_info":[]}
]`
	nicsOne = `[{"ifname":"enp1s0","link_type":"ether","address":"aa:bb:cc:00:00:01","operstate":"UP","addr_info":[{"family":"inet","local":"203.0.113.2","prefixlen":29}]}]`
	// after the takeover: the renamed links with their addresses
	nicsAfter = `[
 {"ifname":"lo","link_type":"loopback","address":"00:00:00:00:00:00","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},
 {"ifname":"wan0","link_type":"ether","address":"aa:bb:cc:00:00:01","addr_info":[{"family":"inet","local":"203.0.113.2","prefixlen":29}]},
 {"ifname":"lan0","link_type":"ether","address":"aa:bb:cc:00:00:02","addr_info":[{"family":"inet","local":"192.168.10.1","prefixlen":24}]}
]`
	nicsAfterNoLan = `[
 {"ifname":"wan0","link_type":"ether","address":"aa:bb:cc:00:00:01","addr_info":[{"family":"inet","local":"203.0.113.2","prefixlen":29}]},
 {"ifname":"lan0","link_type":"ether","address":"aa:bb:cc:00:00:02","addr_info":[]}
]`
	routeStatic = `[{"dst":"default","gateway":"203.0.113.1","dev":"enp1s0","protocol":"static"}]`
	routeDHCP   = `[{"dst":"default","gateway":"10.0.0.1","dev":"enp1s0","protocol":"dhcp"}]`
)

// rig plays the box: `ip -j addr show` answers the interfaces as they are before the takeover and, once networkd is started, as they are after it
// (until the rollback script runs).
type rig struct {
	*apply.FakeRunner
	before, after string
	taken         bool
	armed         bool // the dead-man timer
}

func (r *rig) Run(ctx context.Context, c apply.Cmd) apply.Result {
	s := c.String()
	switch {
	case strings.HasPrefix(s, "systemctl enable --now systemd-networkd"):
		r.taken = true
	case strings.HasPrefix(s, "systemd-run --unit=dmz-takeover-rollback"):
		r.armed = true
	case strings.HasPrefix(s, "sh /usr/lib/dmz/takeover-rollback.sh"):
		r.taken, r.armed = false, false
	case strings.HasPrefix(s, "systemctl stop dmz-takeover-rollback.timer"):
		r.armed = false
	case strings.HasPrefix(s, "systemctl is-active dmz-takeover-rollback.timer"):
		r.FakeRunner.Log = append(r.FakeRunner.Log, s)
		if r.armed {
			return apply.Result{Stdout: "active\n"}
		}
		return apply.Result{Stdout: "inactive\n", Code: 3}
	}
	if strings.HasPrefix(s, "ip -j addr show") {
		r.FakeRunner.Log = append(r.FakeRunner.Log, s)
		if r.taken && r.after != "" {
			return apply.Result{Stdout: r.after}
		}
		return apply.Result{Stdout: r.before}
	}
	return r.FakeRunner.Run(ctx, c)
}

type env struct {
	t        *testing.T
	root     string
	out, err *bytes.Buffer
	run      *rig
	vars     map[string]string
	stdin    string
	prov     []string
	provRC   int
}

func newEnv(t *testing.T, nics, routes string) *env {
	t.Helper()
	old, oldAdopt := host.VerifyWait.Sleep, host.AdoptWait
	host.VerifyWait.Sleep, host.AdoptWait = func(time.Duration) {}, 0
	t.Cleanup(func() { host.AdoptWait = oldAdopt })
	t.Cleanup(func() { host.VerifyWait.Sleep = old })
	root := t.TempDir()
	e := &env{t: t, root: root, out: &bytes.Buffer{}, err: &bytes.Buffer{}, run: &rig{FakeRunner: &apply.FakeRunner{}, before: nics, after: nicsAfter},
		vars: map[string]string{"DMZ_ROOT": root, host.InlineEnv: "1", "SSH_CONNECTION": "10.0.0.9 5555 192.0.2.77 22"}}
	e.run.On(`^ip -j route show default`, apply.Result{Stdout: routes})
	e.run.On(`^hostname$`, apply.Result{Stdout: "fw\n"})
	e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "active\n"})
	e.run.On(`^systemctl is-active sshd`, apply.Result{Stdout: "active\n"})
	e.run.On(`^ss -Hltn sport = :22`, apply.Result{Stdout: "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"})
	e.run.On(`^ss -H -ltn sport = :22`, apply.Result{Stdout: "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"}) // the "before" of the rollback verification
	for _, d := range []string{"etc", "usr/lib/dmz"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(root, "etc/resolv.conf"), []byte("nameserver 9.9.9.9\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("NAME=\"Arch Linux\"\nID=arch\n"), 0o644)
	oldTerm, oldProv, oldEuid := isTerminal, provisionStart, geteuid
	isTerminal = func(io.Reader) bool { return false }
	provisionStart = func(_ *cli.Ctx, addr string) int { e.prov = append(e.prov, addr); return e.provRC }
	geteuid = func() int { return 0 }
	t.Cleanup(func() { isTerminal, provisionStart, geteuid = oldTerm, oldProv, oldEuid })
	return e
}

func (e *env) ctl(args ...string) int {
	e.out.Reset()
	e.err.Reset()
	c := &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.err, Stdin: strings.NewReader(e.stdin), Env: func(k string) string { return e.vars[k] }, Runner: e.run,
		Now: func() time.Time { return time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC) }, Ctx: context.Background()}
	return cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"takeover"}, args...))
}

func (e *env) cfgPath() string { return filepath.Join(e.root, "etc/dmz/dmzd.yml") } // R-CLI-101: the main file of the pair

func (e *env) nodePath() string   { return filepath.Join(e.root, "etc/dmz/node.yml") }
func (e *env) legacyPath() string { return filepath.Join(e.root, "etc/dmz/gateway.yml") }

func (e *env) log() string { return strings.Join(e.run.Log, "\n") }

func resolve(t *testing.T, yml string) *model.Model {
	t.Helper()
	doc, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatalf("the minimal configuration must validate: %v\n%s", err, yml)
	}
	return m
}

func TestFastTakeover_RCLI70_MinimalConfig(t *testing.T) {
	for _, tc := range []struct {
		name, nics, routes, ssh string
		has, hasNot             []string
	}{
		{"static WAN keeps its address, gateway and dns", nicsStatic, routeStatic, "10.0.0.9 5555 192.0.2.77 22",
			[]string{"schema_version: 2", "hostname: fw", `match: {mac: "aa:bb:cc:00:00:01"}`, "name: wan0", "address: 203.0.113.2/29", "gateway: 203.0.113.1", "dns: [9.9.9.9]",
				`match: {mac: "aa:bb:cc:00:00:02"}`, "name: lan0", "address: 192.168.10.1/24", "dhcp: {enabled: false}", "dns: {enabled: false}",
				"wan_to_local: [icmp]", "lan_to_local: [ssh, icmp, api]"}, []string{"hold_ssh", "range:"}},
		{"DHCP WAN stays DHCP and keeps the DNS servers of now", nicsDHCP, routeDHCP, "10.0.0.9 5555 192.0.2.77 22",
			[]string{"address: dhcp", "dns: [9.9.9.9]", "name: lan0", "address: 192.168.10.1/24", "dhcp: {enabled: false}"}, []string{"gateway:", "hold_ssh"}},
		{"a session on the WAN keeps ssh open and held", nicsStatic, routeStatic, "10.0.0.9 5555 203.0.113.2 22",
			[]string{"wan_to_local: [icmp, ssh]", "hold_ssh: all", "lan_to_local: [ssh, icmp, api]"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.nics, tc.routes)
			e.vars["SSH_CONNECTION"] = tc.ssh
			if tc.nics == nicsDHCP {
				e.vars["SSH_CONNECTION"] = ""
			}
			if rc := e.ctl("--lan", "enp2s0", "--address", "192.168.10.1/24", "--dry-run"); rc != 0 {
				t.Fatalf("rc %d: %s", rc, e.err)
			}
			yml := e.out.String()
			for _, w := range tc.has {
				if !strings.Contains(yml, w) {
					t.Errorf("config lacks %q:\n%s", w, yml)
				}
			}
			for _, w := range tc.hasNot {
				if strings.Contains(yml, w) {
					t.Errorf("config must not contain %q:\n%s", w, yml)
				}
			}
			m := resolve(t, yml)
			if len(m.Lans) != 1 || m.Lans[0].Addr == nil || m.Lans[0].Addr.String() != "192.168.10.1/24" || m.Lans[0].Name != "lan0" {
				t.Errorf("one LAN zone lan0 with the management address: %+v", m.Lans)
			}
		})
	}
}

func TestFastTakeover_RCLI70_Refusals(t *testing.T) {
	for _, tc := range []struct {
		name, nics string
		args       []string
		pre        func(e *env)
		want       string
	}{
		{"a one-NIC box", nicsOne, []string{"--lan", "enp1s0", "--address", "192.168.10.1/24"}, nil, "needs a second one"},
		{"the WAN is not a management NIC", nicsStatic, []string{"--lan", "enp1s0", "--address", "192.168.10.1/24"}, nil, "not a NIC that can be the management LAN"},
		{"an address inside the WAN network", nicsStatic, []string{"--lan", "enp2s0", "--address", "203.0.113.5/29"}, nil, "overlaps the WAN network"},
		{"not CIDR", nicsStatic, []string{"--lan", "enp2s0", "--address", "192.168.10.1"}, nil, "not an IPv4 address in CIDR form"},
		{"an existing config without --replace", nicsStatic, []string{"--lan", "enp2s0", "--address", "192.168.10.1/24"}, func(e *env) {
			_ = os.MkdirAll(filepath.Dir(e.cfgPath()), 0o755)
			_ = os.WriteFile(e.cfgPath(), []byte("keep me\n"), 0o640)
		}, "--replace"},
		{"no terminal and no flags: the exact command", nicsStatic, nil, nil, "dmzctl takeover --wan enp1s0 --lan enp2s0 --address CIDR"},
		{"report-180: VLAN devices", nicsStatic, []string{"--wan", "enp1s0", "--lan", "enp2s0", "--address", "192.168.10.1/24"}, func(e *env) {
			_ = os.MkdirAll(filepath.Join(e.root, "proc/net/vlan"), 0o755)
			_ = os.WriteFile(filepath.Join(e.root, "proc/net/vlan/config"), []byte("VLAN Dev name    | VLAN ID\nName-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD\n"+
				"ens16.100      | 100  | ens16\nens16.200      | 200  | ens16\n"), 0o600)
		}, "this box has VLAN devices (ens16.100 on ens16, ens16.200 on ens16): the fast takeover binds whole NICs"},
		{"Q-CLI-28: a VLAN dmzd's own file makes is not foreign", nicsStatic, []string{"--wan", "enp1s0", "--lan", "enp2s0", "--address", "192.168.10.1/24"}, func(e *env) {
			_ = os.MkdirAll(filepath.Join(e.root, "proc/net/vlan"), 0o755)
			_ = os.WriteFile(filepath.Join(e.root, "proc/net/vlan/config"), []byte("VLAN Dev name    | VLAN ID\nName-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD\n"+
				"lan0      | 200  | ens16\nens16.100      | 100  | ens16\n"), 0o600)
			_ = os.MkdirAll(filepath.Join(e.root, "etc/systemd/network"), 0o755)
			_ = os.WriteFile(filepath.Join(e.root, "etc/systemd/network/05-dmz-link-lan0.netdev"), []byte("[NetDev]\nName=lan0\nKind=vlan\n"), 0o644)
		}, "this box has VLAN devices (ens16.100 on ens16): the fast takeover binds whole NICs"},
		{"not root", nicsStatic, []string{"--lan", "enp2s0", "--address", "192.168.10.1/24"}, func(e *env) {
			delete(e.vars, "DMZ_ROOT")
			geteuid = func() int { return 1000 }
		}, "must run as root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.nics, routeStatic)
			if tc.pre != nil {
				tc.pre(e)
			}
			if rc := e.ctl(tc.args...); rc == 0 || !strings.Contains(e.err.String(), tc.want) {
				t.Fatalf("rc %d, want a refusal mentioning %q:\nout:%s\nerr:%s", rc, tc.want, e.out, e.err)
			}
			if strings.Contains(e.log(), "systemd") || strings.Contains(e.log(), "systemctl disable") {
				t.Errorf("a refusal changes nothing:\n%s", e.log())
			}
			if b, _ := os.ReadFile(e.cfgPath()); len(b) > 0 && string(b) != "keep me\n" {
				t.Errorf("a refusal writes nothing:\n%s", b)
			}
		})
	}
}

func TestFastTakeover_RCLI70_ReplaceTakesARestorePoint(t *testing.T) {
	e := newEnv(t, nicsStatic, routeStatic)
	_ = os.MkdirAll(filepath.Dir(e.legacyPath()), 0o755)
	_ = os.WriteFile(e.legacyPath(), []byte("old\n"), 0o640)
	if rc := e.ctl("--lan", "enp2s0", "--address", "192.168.10.1/24", "--replace"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
	}
	if b, _ := os.ReadFile(e.cfgPath()); !strings.Contains(string(b), "schema_version: 3") { // R-CFG-68: the two files are written at the newest schema
		t.Errorf("the config was not replaced:\n%s", b)
	}
	if baks, _ := filepath.Glob(e.legacyPath() + ".bak-*"); len(baks) != 1 {
		t.Errorf("the replaced one-file configuration is kept beside the pair: %v", baks)
	}
	pts, _ := filepath.Glob(filepath.Join(e.root, "var/lib/dmz/restore/*"))
	if len(pts) == 0 {
		t.Errorf("a restore point must be taken before the replace (looked in var/lib/dmz/restore)")
	}
}

// R-CLI-101: the takeover writes node.yml (this node) and dmzd.yml (the rest), not a gateway.yml.
func TestFastTakeover_RCLI101_WritesTheTwoFiles(t *testing.T) {
	e := newEnv(t, nicsStatic, routeStatic)
	if rc := e.ctl("--lan", "enp2s0", "--address", "192.168.10.1/24"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
	}
	n, _ := os.ReadFile(e.nodePath())
	m, _ := os.ReadFile(e.cfgPath())
	for _, w := range []string{"schema_version: 3", "hostname: fw", "wan:", "lan:", "address: 192.168.10.1/24"} { // R-CFG-68
		if !strings.Contains(string(n), w) {
			t.Errorf("node.yml lacks %q:\n%s", w, n)
		}
	}
	for _, w := range []string{"schema_version: 3", "firewall:", "lan_to_local"} {
		if !strings.Contains(string(m), w) {
			t.Errorf("dmzd.yml lacks %q:\n%s", w, m)
		}
	}
	if strings.Contains("\n"+string(m), "\nwan:") || strings.Contains("\n"+string(n), "\nfirewall:") {
		t.Errorf("each key in its own file:\nnode.yml\n%s\ndmzd.yml\n%s", n, m)
	}
	if _, err := os.Stat(e.legacyPath()); err == nil {
		t.Error("no gateway.yml is written")
	}
	merged, err := config.ReadFile(e.cfgPath())
	if err != nil {
		t.Fatal(err)
	}
	resolve(t, string(merged)) // the pair, merged, is a valid configuration
}

func TestFastTakeover_RCLI101_AFailedTakeoverRemovesThePair(t *testing.T) {
	e := newEnv(t, nicsStatic, routeStatic)
	e.run.On(`^systemctl enable --now systemd-networkd`, apply.Result{Stderr: "boom", Code: 1})
	if rc := e.ctl("--lan", "enp2s0", "--address", "192.168.10.1/24"); rc == 0 {
		t.Skip("the fake did not fail the takeover; the failure path is covered by TestFastTakeover_RCLI71_FailedCheckRollsBackAndNamesIt")
	}
	for _, p := range []string{e.nodePath(), e.cfgPath()} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s must be removed again after a takeover that did not complete", p)
		}
	}
}

func TestFastTakeover_RCLI70_DryRunChangesNothing(t *testing.T) {
	e := newEnv(t, nicsStatic, routeStatic)
	if rc := e.ctl("--lan", "enp2s0", "--address", "192.168.10.1/24", "--dry-run"); rc != 0 {
		t.Fatalf("rc %d: %s", rc, e.err)
	}
	if _, err := os.Stat(e.cfgPath()); err == nil {
		t.Error("--dry-run must not write the config")
	}
	if _, err := os.Stat(filepath.Join(e.root, host.StatusFile)); err == nil {
		t.Error("--dry-run must not start a takeover")
	}
	for _, l := range e.run.Log {
		if !strings.HasPrefix(l, "ip ") && !strings.HasPrefix(l, "hostname") {
			t.Errorf("--dry-run runs only read-only discovery, ran %q", l)
		}
	}
	if len(e.prov) != 0 {
		t.Error("--dry-run starts no provisioning")
	}
}

func TestFastTakeover_RCLI70_PromptsAtATerminal(t *testing.T) {
	e := newEnv(t, nicsStatic, routeStatic)
	isTerminal = func(io.Reader) bool { return true }
	e.stdin = "\naa:bb:cc:00:00:02\n203.0.113.4/29\n192.168.10.1/24\n"
	if rc := e.ctl("--dry-run"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
	}
	if !strings.Contains(e.out.String(), "enp2s0  aa:bb:cc:00:00:02") || !strings.Contains(e.err.String(), "overlaps the WAN network") ||
		!strings.Contains(e.out.String(), "address: 192.168.10.1/24") {
		t.Errorf("the prompt lists the NICs with MACs, re-asks an overlapping address and takes the next one:\nout:%s\nerr:%s", e.out, e.err)
	}
}

func TestFastTakeover_RCLI71_AutoConfirmHappyPath(t *testing.T) {
	e := newEnv(t, nicsStatic, routeStatic)
	if rc := e.ctl("--lan", "enp2s0", "--address", "192.168.10.1/24", "--keep", "foo.service"); rc != 0 {
		t.Fatalf("rc %d\nout:%s\nerr:%s", rc, e.out, e.err)
	}
	log := e.log()
	order := []string{"systemd-run --unit=dmz-takeover-rollback", "systemctl enable --now systemd-networkd.service", "ip -j addr show", "ip -j route show default",
		"ping -c 2 -W 2 203.0.113.1", "systemctl is-active sshd", "ss -Hltn sport = :22", "systemctl stop dmz-takeover-rollback.timer", "systemctl enable --now dmzd.service"}
	at := 0
	for _, w := range order {
		i := strings.Index(log[at:], w)
		if i < 0 {
			t.Fatalf("the command %q is missing (or out of order) after position %d:\n%s", w, at, log)
		}
		at += i + len(w)
	}
	if strings.Contains(log, "dmz-installer-remove") || strings.Contains(log, "systemd-run --unit=dmz-installer") {
		t.Errorf("the auto-confirm does not schedule the installer removal:\n%s", log)
	}
	if len(e.prov) != 1 || e.prov[0] != "192.168.10.1" {
		t.Errorf("provisioning starts on the management address: %v", e.prov)
	}
	b, _ := os.ReadFile(filepath.Join(e.root, host.StatusFile))
	var st host.Status
	_ = json.Unmarshal(b, &st)
	if st.State != host.StConfirmed {
		t.Errorf("status %q, want confirmed", st.State)
	}
	// the journal was switched on for the run, with the steps
	es, _ := journal.Read(e.root, time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC), "")
	var steps []string
	for _, x := range es {
		if x.Kind == "step" {
			steps = append(steps, x.Msg)
		}
	}
	if j := strings.Join(steps, "\n"); !strings.Contains(j, "wrote the minimal configuration") || !strings.Contains(j, "every check passed") || !strings.Contains(j, "provision start") {
		t.Errorf("R-CLI-71: every step is a step line in the journal:\n%s", j)
	}
	if !strings.Contains(e.out.String(), "Verified and confirmed") {
		t.Errorf("out:%s", e.out)
	}
}

func TestFastTakeover_RCLI71_DHCPWANNeedsALeaseGateway(t *testing.T) {
	e := newEnv(t, nicsDHCP, routeDHCP)
	e.run.after = `[{"ifname":"wan0","link_type":"ether","address":"aa:bb:cc:00:00:01","addr_info":[]},{"ifname":"lan0","link_type":"ether","address":"aa:bb:cc:00:00:02","addr_info":[{"family":"inet","local":"192.168.10.1","prefixlen":24}]}]`
	if rc := e.ctl("--lan", "enp2s0", "--address", "192.168.10.1/24"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
	}
	if len(e.run.Ran("ping")) != 0 {
		t.Errorf("a DHCP WAN is verified by its lease gateway, not a ping:\n%s", e.log())
	}
	f := newEnv(t, nicsDHCP, routeDHCP)
	f.run.after = e.run.after
	f.run.On(`^ip -j route show default`, apply.Result{Stdout: `[{"dst":"default","dev":"wan0","protocol":"dhcp"}]`})
	if rc := f.ctl("--lan", "enp2s0", "--address", "192.168.10.1/24"); rc == 0 || !strings.Contains(f.err.String(), `"gateway"`) {
		t.Errorf("a lease without a gateway fails the check: rc %d\n%s", rc, f.err)
	}
}

func TestFastTakeover_RCLI71_FailedCheckRollsBackAndNamesIt(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(e *env)
		want  string
	}{
		{"address missing", func(e *env) { e.run.after = nicsAfterNoLan }, `"addresses"`},
		{"no default route", func(e *env) {
			e.run.On(`^ip -j route show default`, apply.Result{Stdout: routeStatic}, apply.Result{Stdout: "[]"})
		}, `"default route"`},
		{"gateway does not answer", func(e *env) { e.run.On(`^ping `, apply.Result{Code: 1}) }, `"gateway"`},
		{"sshd not active", func(e *env) { e.run.On(`^systemctl is-active sshd`, apply.Result{Stdout: "inactive\n", Code: 3}) }, `"sshd"`},
		{"sshd not listening", func(e *env) { e.run.On(`^ss -Hltn sport = :22`, apply.Result{}) }, `"sshd listening"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nicsStatic, routeStatic)
			tc.setup(e)
			if rc := e.ctl("--lan", "enp2s0", "--address", "192.168.10.1/24"); rc == 0 {
				t.Fatalf("a failed check must fail the takeover\n%s", e.out)
			}
			if !strings.Contains(e.err.String(), tc.want) || !strings.Contains(e.err.String(), "Rolling back") {
				t.Errorf("the failed check is named and the rollback announced (%s):\n%s", tc.want, e.err)
			}
			log := e.log()
			if !strings.Contains(log, "sh /usr/lib/dmz/takeover-rollback.sh") || strings.Contains(log, "enable --now dmzd.service") {
				t.Errorf("rolled back at once, never enabled dmzd:\n%s", log)
			}
			if len(e.prov) != 0 {
				t.Error("no provisioning after a rollback")
			}
			if _, err := os.Stat(e.cfgPath()); err == nil {
				t.Error("the configuration this command wrote is removed after the rollback")
			}
		})
	}
}

func TestFastTakeover_RCLI71_NoAutoConfirmLeavesTheConfirm(t *testing.T) {
	e := newEnv(t, nicsStatic, routeStatic)
	if rc := e.ctl("--lan", "enp2s0", "--address", "192.168.10.1/24", "--no-auto-confirm"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
	}
	log := e.log()
	for _, not := range []string{"ping ", "\nsystemctl is-active sshd\n", "enable --now dmzd.service", "systemctl stop dmz-takeover-rollback.timer"} {
		if strings.Contains("\n"+log+"\n", not) || (!strings.HasPrefix(not, "\n") && strings.Contains(log, not)) {
			t.Errorf("--no-auto-confirm runs no verify or confirm (%q):\n%s", not, log)
		}
	}
	if !strings.Contains(e.out.String(), "dmzctl host confirm") || len(e.prov) != 0 {
		t.Errorf("tells the operator to confirm from a second session; provisioning waits: %v\n%s", e.prov, e.out)
	}
}

func TestFastTakeover_RCLI71_ProvisioningFailureIsANote(t *testing.T) {
	e := newEnv(t, nicsStatic, routeStatic)
	e.provRC = 1
	if rc := e.ctl("--lan", "enp2s0", "--address", "192.168.10.1/24"); rc != 0 {
		t.Fatalf("the box is confirmed, so the exit is 0: rc %d\n%s", rc, e.err)
	}
	if !strings.Contains(e.out.String(), "provisioning did not start: run dmzctl provision start --address 192.168.10.1") {
		t.Errorf("out:%s", e.out)
	}
}

// R-CLI-71: the network settles after the apply: a DHCP lease that arrives on the third check is confirmed, not rolled back.
func TestFastTakeover_RCLI71_VerifyWaitsForTheLease(t *testing.T) {
	e := newEnv(t, nicsDHCP, routeDHCP)
	e.run.after = `[{"ifname":"wan0","link_type":"ether","address":"aa:bb:cc:00:00:01","addr_info":[]},{"ifname":"lan0","link_type":"ether","address":"aa:bb:cc:00:00:02","addr_info":[{"family":"inet","local":"192.168.10.1","prefixlen":24}]}]`
	e.run.On(`^ip -j route show default`, apply.Result{Stdout: "[]"}, apply.Result{Stdout: "[]"}, apply.Result{Stdout: routeDHCP})
	if rc := e.ctl("--lan", "enp2s0", "--address", "192.168.10.1/24"); rc != 0 || !strings.Contains(e.out.String(), "Verified and confirmed") {
		t.Fatalf("a late lease is waited for: rc %d\n%s\n%s", rc, e.out, e.err)
	}
}

// R-CLI-71, Q-CLI-18: a stopped sshd is started once before it is judged.
func TestFastTakeover_RCLI71_StartsAStoppedSshd(t *testing.T) {
	e := newEnv(t, nicsStatic, routeStatic)
	e.run.On(`^systemctl is-active sshd$`, apply.Result{Stdout: "inactive\n", Code: 3}, apply.Result{Stdout: "active\n"})
	if rc := e.ctl("--lan", "enp2s0", "--address", "192.168.10.1/24"); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, e.err)
	}
	if len(e.run.Ran("systemctl enable --now sshd.service")) == 0 {
		t.Errorf("sshd was not started:\n%s", e.log())
	}
}

// R-CLI-70 (local KVM test 2026-11-22): on a box with systemd-resolved, /etc/resolv.conf names only the stub 127.0.0.53. The minimal config of a static WAN
// then had no dns, dmzd's WAN .network had no DNS= and resolved fell back to its built-in public servers: a split-horizon name (the rig's Forgejo) no
// longer resolved after the takeover. The upstream servers are read from resolved's own list, /run/systemd/resolve/resolv.conf.
func TestFastTakeover_RCLI70_StaticWANKeepsTheDNSBehindTheResolvedStub(t *testing.T) {
	e := newEnv(t, nicsStatic, routeStatic)
	_ = os.WriteFile(filepath.Join(e.root, "etc/resolv.conf"), []byte("# stub\nnameserver 127.0.0.53\noptions edns0 trust-ad\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(e.root, "run/systemd/resolve"), 0o755)
	_ = os.WriteFile(filepath.Join(e.root, "run/systemd/resolve/resolv.conf"), []byte("nameserver 10.77.0.53\nnameserver 10.77.0.54\n"), 0o644)
	if rc := e.ctl("--lan", "enp2s0", "--address", "192.168.10.1/24", "--dry-run"); rc != 0 {
		t.Fatalf("rc %d: %s", rc, e.err)
	}
	if !strings.Contains(e.out.String(), "dns: [10.77.0.53, 10.77.0.54]") {
		t.Errorf("the static WAN must keep resolved's upstream servers:\n%s", e.out)
	}
}

// R-CLI-70, Q-CLI-21: the admin names the WAN; the default route only suggests it.
func TestFastTakeover_RCLI70_ExplicitWANWhenTheDefaultRouteIsOnTheLANSide(t *testing.T) {
	e := newEnv(t, nicsStatic, routeStatic) // enp1s0 holds the default route and the session; enp2s0 has no address
	e.vars["SSH_CONNECTION"] = "10.0.0.9 5555 203.0.113.2 22"
	if rc := e.ctl("--wan", "enp2s0", "--lan", "enp1s0", "--address", "192.168.10.1/24", "--dry-run"); rc != 0 {
		t.Fatalf("rc %d: %s", rc, e.err)
	}
	yml := e.out.String()
	m := resolve(t, yml)
	if m.Wan.Name != "wan0" || !strings.Contains(yml, `wan:
  match: {mac: "aa:bb:cc:00:00:02"}`) {
		t.Errorf("the WAN is the NIC that was named, matched by its MAC:\n%s", yml)
	}
	if !strings.Contains(yml, `lan:
  match: {mac: "aa:bb:cc:00:00:01"}`) || !strings.Contains(yml, "address: 192.168.10.1/24") {
		t.Errorf("the LAN is the NIC that held the default route:\n%s", yml)
	}
	if strings.Contains(yml, "gateway: 203.0.113.1") || strings.Contains(yml, "hold_ssh") {
		t.Errorf("the default route's gateway belongs to its own NIC, and the session is not on the WAN:\n%s", yml)
	}
	if !strings.Contains(e.err.String(), "ssh session arrives on enp1s0") {
		t.Errorf("a session on the NIC that becomes the LAN is warned about:\n%s", e.err)
	}
}

func TestFastTakeover_RCLI70_ExplicitWANRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"the default-route NIC as the LAN needs the WAN named", []string{"--lan", "enp1s0", "--address", "192.168.10.1/24"}, "--wan NIC"},
		{"an unknown WAN", []string{"--wan", "eth9", "--lan", "enp2s0", "--address", "192.168.10.1/24"}, `"eth9" is not a NIC of this box`},
		{"the same NIC as WAN and LAN", []string{"--wan", "enp2s0", "--lan", "enp2s0", "--address", "192.168.10.1/24"}, "not a NIC that can be the management LAN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nicsStatic, routeStatic)
			if rc := e.ctl(tc.args...); rc == 0 || !strings.Contains(e.err.String(), tc.want) {
				t.Fatalf("rc %d, want a refusal mentioning %q:\n%s", rc, tc.want, e.err)
			}
		})
	}
}

func TestFastTakeover_RCLI70_PromptsForTheWAN(t *testing.T) {
	for _, tc := range []struct{ name, stdin, wanMAC string }{
		{"Enter takes the default-route NIC", "\nenp2s0\n192.168.10.1/24\n", "aa:bb:cc:00:00:01"},
		{"naming the other NIC", "enp2s0\nenp1s0\n192.168.10.1/24\n", "aa:bb:cc:00:00:02"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nicsStatic, routeStatic)
			isTerminal = func(io.Reader) bool { return true }
			e.stdin = tc.stdin
			if rc := e.ctl("--dry-run"); rc != 0 {
				t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
			}
			if !strings.Contains(e.out.String(), "enp1s0  aa:bb:cc:00:00:01  203.0.113.2/29  <- default route") {
				t.Errorf("the prompt lists each NIC with its address and marks the default route:\n%s", e.out)
			}
			if !strings.Contains(strings.ToLower(e.out.String()), "wan:\n  match: {mac: \""+tc.wanMAC) {
				t.Errorf("the WAN is %s:\n%s", tc.wanMAC, e.out)
			}
		})
	}
}
