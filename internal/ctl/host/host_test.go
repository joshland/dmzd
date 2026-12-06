// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/sysctl"
)

const twoNics = `[
 {"ifname":"lo","link_type":"loopback","address":"00:00:00:00:00:00","operstate":"UNKNOWN","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},
 {"ifname":"enp1s0","link_type":"ether","address":"AA:BB:CC:00:00:01","operstate":"UP","addr_info":[{"family":"inet","local":"203.0.113.2","prefixlen":29}]},
 {"ifname":"enp2s0","link_type":"ether","address":"aa:bb:cc:00:00:02","operstate":"UP","addr_info":[]},
 {"ifname":"docker0","link_type":"ether","address":"02:42:00:00:00:01","operstate":"DOWN","addr_info":[{"family":"inet","local":"172.17.0.1","prefixlen":16}]},
 {"ifname":"wg0","link_type":"none","address":"","addr_info":[]}
]`

const routeStatic = `[{"dst":"default","gateway":"203.0.113.1","dev":"enp1s0","protocol":"static"}]`
const resolv = "# Generated\nnameserver 127.0.0.53\nnameserver 9.9.9.9\nsearch lan\n"

func TestParseNet(t *testing.T) {
	n, err := ParseNet("fw", twoNics, routeStatic, resolv, "203.0.113.2")
	if err != nil {
		t.Fatal(err)
	}
	if len(n.NICs) != 2 || n.NICs[0].Name != "enp1s0" || n.NICs[0].MAC != "aa:bb:cc:00:00:01" || n.NICs[0].Addr.String() != "203.0.113.2/29" {
		t.Errorf("NICs (docker0, wg0 and lo are not NICs): %+v", n.NICs)
	}
	if n.Default != "enp1s0" || n.Gateway.String() != "203.0.113.1" || n.Mgmt != "enp1s0" {
		t.Errorf("default %q gateway %v mgmt %q", n.Default, n.Gateway, n.Mgmt)
	}
	if len(n.DNS) != 1 || n.DNS[0].String() != "9.9.9.9" {
		t.Errorf("a stub resolver is not a nameserver: %v", n.DNS)
	}
}

func validates(t *testing.T, yml string) error {
	t.Helper()
	doc, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	_, err = model.Resolve(doc)
	return err
}

func TestDraftTwoNicsValidatesAndKeepsSSH(t *testing.T) {
	n, _ := ParseNet("fw", twoNics, routeStatic, resolv, "203.0.113.2")
	d := MakeDraft(n, "2026-10-30")
	for _, want := range []string{"address: 203.0.113.2/29", "gateway: 203.0.113.1", "dns: [9.9.9.9]", `mac: "aa:bb:cc:00:00:01"`, `mac: "aa:bb:cc:00:00:02"`,
		"wan_to_local: [icmp, ssh]", `range: "192.168.1.100 - 192.168.1.199"`} {
		if !strings.Contains(d.YAML, want) {
			t.Errorf("draft lacks %q:\n%s", want, d.YAML)
		}
	}
	if err := validates(t, d.YAML); err != nil {
		t.Errorf("the draft of a two-NIC box must validate: %v\n%s", err, d.YAML)
	}
}

func TestDraftDhcpWanAndOneNic(t *testing.T) {
	one := `[{"ifname":"ens3","link_type":"ether","address":"52:54:00:aa:bb:cc","operstate":"UP","addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":24,"dynamic":true}]}]`
	n, _ := ParseNet("vm", one, `[{"dst":"default","gateway":"10.0.0.1","dev":"ens3","protocol":"dhcp"}]`, "", "")
	d := MakeDraft(n, "2026-10-30")
	if !strings.Contains(d.YAML, "address: dhcp") || strings.Contains(d.YAML, "gateway: 10.0.0.1") {
		t.Errorf("a DHCP WAN stays DHCP:\n%s", d.YAML)
	}
	if err := validates(t, d.YAML); err == nil {
		t.Error("a one-NIC draft has a placeholder LAN and must not validate silently")
	}
	joined := strings.Join(d.Notes, "\n")
	if !strings.Contains(joined, "only one ethernet interface") || !strings.Contains(joined, "unknown") {
		t.Errorf("notes: %v", d.Notes)
	}
}

type env struct {
	t        *testing.T
	root     string
	out, err *bytes.Buffer
	run      *apply.FakeRunner
	vars     map[string]string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	killWait, dnsRetryWait, restoreWait, settleWait = 0, 0, 0, 0 // the pauses of the port 53 check and of the TERM wait
	root := t.TempDir()
	e := &env{t: t, root: root, out: &bytes.Buffer{}, err: &bytes.Buffer{}, run: &apply.FakeRunner{}, vars: map[string]string{"DMZ_ROOT": root, "DMZ_CONFIG": filepath.Join(root, "etc/dmz/gateway.yml"), InlineEnv: "1", "SSH_CONNECTION": "10.0.0.9 5555 203.0.113.2 22"}}
	e.run.On(`^ip -j addr show`, apply.Result{Stdout: twoNics})
	e.run.On(`^ip -j route show default`, apply.Result{Stdout: routeStatic})
	e.run.On(`^hostname$`, apply.Result{Stdout: "fw\n"})
	e.run.On(`^ss -H -lunpt sport = :53$`, apply.Result{Stdout: ssDnsdist}) // R-CLI-67: dnsdist holds port 53 after the apply
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, "etc/resolv.conf"), []byte(resolv), 0o644)
	_ = os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("NAME=\"Arch Linux\"\nID=arch\n"), 0o644)
	return e
}

func newCtx(e *env) *cli.Ctx {
	return &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.err, Stdin: strings.NewReader(""), Env: func(k string) string { return e.vars[k] }, Runner: e.run,
		Now: func() time.Time { return time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC) }, Ctx: context.Background()}
}

func (e *env) ctl(args ...string) int {
	e.out.Reset()
	e.err.Reset()
	c := &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.err, Stdin: strings.NewReader(""), Env: func(k string) string { return e.vars[k] }, Runner: e.run,
		Now: func() time.Time { return time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC) }, Ctx: context.Background()}
	return cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"host"}, args...))
}

func TestAdoptWritesOnceAndRefusesToReplace(t *testing.T) {
	e := newEnv(t)
	if rc := e.ctl("adopt", "--write"); rc != 0 {
		t.Fatalf("adopt: rc %d: %s", rc, e.err)
	}
	path := filepath.Join(e.root, "etc/dmz/gateway.yml")
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), "aa:bb:cc:00:00:01") {
		t.Fatalf("draft not written: %v", err)
	}
	if rc := e.ctl("adopt", "--write"); rc == 0 || !strings.Contains(e.err.String(), "exists") {
		t.Errorf("a second --write must refuse: rc %d %s", rc, e.err)
	}
	if rc := e.ctl("adopt", "--write", "--force"); rc != 0 {
		t.Errorf("--force replaces: rc %d %s", rc, e.err)
	}
}

func TestCheckFindsNetworkManager(t *testing.T) {
	e := newEnv(t)
	e.run.On(`^systemctl is-active NetworkManager.service`, apply.Result{Stdout: "active\n"})
	e.run.On(`^systemctl is-enabled NetworkManager.service`, apply.Result{Stdout: "enabled\n"})
	e.run.On(`^systemctl is-active docker.service`, apply.Result{Stdout: "active\n"})
	if rc := e.ctl("check"); rc != 1 {
		t.Errorf("a box with NetworkManager active needs fixing: rc %d\n%s", rc, e.out)
	}
	out := e.out.String()
	for _, want := range []string{"NetworkManager", "dmzctl host takeover", "docker", "Arch Linux"} {
		if !strings.Contains(out, want) {
			t.Errorf("check output lacks %q:\n%s", want, out)
		}
	}
}

func TestCheckCleanBox(t *testing.T) {
	e := newEnv(t)
	e.run.On(`^systemctl is-active `, apply.Result{Stdout: "inactive\n", Code: 3})
	e.run.On(`^systemctl is-enabled `, apply.Result{Stdout: "disabled\n", Code: 1})
	if rc := e.ctl("check"); rc != 0 {
		t.Errorf("rc %d\n%s", rc, e.out)
	}
}

func TestTakeoverOrderAndRollbackOnFailure(t *testing.T) {
	e := newEnv(t)
	if rc := e.ctl("adopt", "--write"); rc != 0 {
		t.Fatalf("adopt: %s", e.err)
	}
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
		t.Fatalf("takeover: rc %d\n%s\n%s", rc, e.out, e.err)
	}
	log := strings.Join(e.run.Log, "\n")
	arm := strings.Index(log, "systemd-run --unit=dmz-takeover-rollback --on-active=5m")
	off := strings.Index(log, "systemctl disable --now NetworkManager.service")
	on := strings.Index(log, "systemctl enable --now systemd-networkd.service")
	if arm < 0 || off < 0 || on < 0 || !(arm < off && off < on) {
		t.Errorf("the timer is armed first, then NetworkManager stops, then networkd starts:\n%s", log)
	}
	if b, err := os.ReadFile(filepath.Join(e.root, "usr/lib/dmz/takeover-rollback.sh")); err != nil || !strings.Contains(string(b), "enable --now NetworkManager.service") {
		t.Errorf("rollback script: %v", err)
	}
	if !strings.Contains(e.out.String(), "dmzctl host confirm") || !strings.Contains(e.out.String(), "12:05") {
		t.Errorf("tells the operator what to do and when it rolls back:\n%s", e.out)
	}

	// a step fails after the timer is armed: the rollback runs at once
	f := newEnv(t)
	f.ctl("adopt", "--write")
	f.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	f.run.On(`^systemctl enable --now systemd-networkd.service`, apply.Result{Code: 1, Stderr: "boom"})
	if rc := f.ctl("takeover"); rc == 0 {
		t.Error("a failed step must fail the takeover")
	}
	if !strings.Contains(strings.Join(f.run.Log, "\n"), "sh /usr/lib/dmz/takeover-rollback.sh") {
		t.Errorf("rollback was not started:\n%s", strings.Join(f.run.Log, "\n"))
	}
}

// A box without NetworkManager (the field's dmzd-0): systemctl disable fails on a missing unit; the takeover must not.
func TestTakeover_NoNetworkManagerInstalled(t *testing.T) {
	e := newEnv(t)
	if rc := e.ctl("adopt", "--write"); rc != 0 {
		t.Fatalf("adopt: %s", e.err)
	}
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	e.run.On(`^systemctl cat NetworkManager`, apply.Result{Code: 1, Stderr: "No files found"})
	e.run.On(`^systemctl disable --now NetworkManager`, apply.Result{Code: 1, Stderr: "Unit NetworkManager.service does not exist"})
	if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
		t.Fatalf("takeover: rc %d\n%s\n%s", rc, e.out, e.err)
	}
	if strings.Contains(strings.Join(e.run.Log, "\n"), "systemctl disable --now NetworkManager") {
		t.Errorf("must not disable a unit that is not installed:\n%s", strings.Join(e.run.Log, "\n"))
	}
}

func TestTakeoverRefusesWithoutAValidConfigOrWhilePending(t *testing.T) {
	e := newEnv(t)
	if rc := e.ctl("takeover"); rc == 0 || !strings.Contains(e.err.String(), "adopt") {
		t.Errorf("no config: rc %d %s", rc, e.err)
	}
	e.ctl("adopt", "--write")
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "active\n"})
	if rc := e.ctl("takeover"); rc == 0 || !strings.Contains(e.err.String(), "already waiting") {
		t.Errorf("pending: rc %d %s", rc, e.err)
	}
	if rc := e.ctl("takeover", "--window", "99"); rc == 0 {
		t.Error("the window is 1 to 60")
	}
}

func TestConfirm(t *testing.T) {
	e := newEnv(t)
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	if rc := e.ctl("confirm"); rc == 0 {
		t.Error("nothing pending: confirm must say so")
	}
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "active\n"})
	e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "active\n"})
	if rc := e.ctl("confirm"); rc != 0 {
		t.Fatalf("confirm: %d %s", rc, e.err)
	}
	log := strings.Join(e.run.Log, "\n")
	if !strings.Contains(log, "systemctl stop dmz-takeover-rollback.timer") || !strings.Contains(log, "systemctl mask NetworkManager.service") {
		t.Errorf("confirm cancels the timer and masks NetworkManager:\n%s", log)
	}
}

func TestSysctlRows_QCFG4(t *testing.T) {
	m := &model.Model{Sysctl: &sysctl.Section{Dangerous: map[string]any{"a": 0, "b": 1}}, SysctlAlerts: []sysctl.Finding{
		{Path: "sysctl.dangerous", Key: "a", Severity: sysctl.SevCritical}, {Path: "sysctl.dangerous", Key: "b", Severity: sysctl.SevWarning}}}
	rows := SysctlRows(m)
	if len(rows) != 2 || rows[0].Level != "warn" || !strings.Contains(rows[0].Detail, "CRITICAL") || !strings.Contains(rows[0].Detail, "a=0") || !strings.Contains(rows[1].Detail, "b=1") {
		t.Errorf("rows %+v", rows)
	}
	if got := SysctlRows(&model.Model{}); got != nil {
		t.Errorf("no section: %+v", got)
	}
}

// R-CLI-70, Q-CLI-21: the roles named by the admin replace the guess; the default route's gateway stays with its own NIC.
func TestDraft_RCLI70_NamedRolesReplaceTheDefaultRouteGuess(t *testing.T) {
	n, _ := ParseNet("fw", twoNics, routeStatic, resolv, "203.0.113.2") // enp1s0 holds the default route and the session
	d := MakeDraftFor(n, "2026-12-05", "aa:bb:cc:00:00:02", "enp1s0")
	for _, want := range []string{"wan:\n  match: {mac: \"aa:bb:cc:00:00:02\"}", "lan:\n  match: {mac: \"aa:bb:cc:00:00:01\"}", "address: 203.0.113.2/29"} {
		if !strings.Contains(d.YAML, want) {
			t.Errorf("draft lacks %q:\n%s", want, d.YAML)
		}
	}
	if strings.Contains(d.YAML, "gateway: 203.0.113.1") {
		t.Errorf("the gateway of the default route belongs to its own NIC, which is the LAN here:\n%s", d.YAML)
	}
	if def := MakeDraft(n, "2026-12-05"); !strings.Contains(def.YAML, "wan:\n  match: {mac: \"aa:bb:cc:00:00:01\"}") {
		t.Errorf("without names the default-route NIC is still the guess:\n%s", def.YAML)
	}
}

// R-CLI-101: on the default path `host adopt --write` writes node.yml and dmzd.yml; a replaced one-file configuration is kept beside them.
func TestAdopt_RCLI101_WritesThePair(t *testing.T) {
	e := newEnv(t)
	delete(e.vars, "DMZ_CONFIG") // the default path: the split layout
	dir := filepath.Join(e.root, "etc/dmz")
	if rc := e.ctl("adopt", "--write"); rc != 0 {
		t.Fatalf("adopt: %s", e.err)
	}
	n, _ := os.ReadFile(filepath.Join(dir, "node.yml"))
	m, _ := os.ReadFile(filepath.Join(dir, "dmzd.yml"))
	if !strings.Contains(string(n), "wan:") || !strings.Contains(string(n), "hostname:") || !strings.Contains(string(m), "firewall:") {
		t.Errorf("node.yml has the box, dmzd.yml the policy:\nnode.yml\n%s\ndmzd.yml\n%s", n, m)
	}
	if _, err := os.Stat(filepath.Join(dir, "gateway.yml")); err == nil {
		t.Error("no gateway.yml is written")
	}
	merged, err := config.ReadFile(filepath.Join(dir, "dmzd.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := validates(t, string(merged)); err != nil {
		t.Errorf("the pair, merged, is the validated draft: %v", err)
	}
	if rc := e.ctl("adopt", "--write"); rc == 0 || !strings.Contains(e.err.String(), "--force") {
		t.Errorf("a second write without --force is refused: %s", e.err)
	}
}
