// SPDX-License-Identifier: GPL-2.0-only

package haadd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/bootstrap"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/journal"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// R-CLI-78. TestProbe_RCLI78_FrameRoundTrip: a probe frame carries its nonce and role, plain or with one VLAN tag; anything else is not a probe.
func TestProbe_RCLI78_FrameRoundTrip(t *testing.T) {
	src := net.HardwareAddr{0x52, 0x54, 0, 0xaa, 0, 1}
	f := encodeProbe(src, "0123456789abcdef", RoleHA)
	if len(f) < 60 || !bytes.Equal(f[:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) || !bytes.Equal(f[6:12], src) {
		t.Fatalf("frame header: % x", f[:14])
	}
	tagged := append(append(append([]byte{}, f[:12]...), 0x81, 0x00, 0x00, 0x14), f[12:]...)
	for _, tc := range []struct {
		name  string
		frame []byte
		ok    bool
	}{
		{"plain", f, true},
		{"vlan tagged", tagged, true},
		{"other ethertype", append(append(append([]byte{}, f[:12]...), 0x08, 0x00), f[14:]...), false},
		{"wrong magic", append(append([]byte{}, f[:14]...), []byte("dmzd-ha-add/9 0123456789abcdef ha")...), false},
		{"unknown role", append(append([]byte{}, f[:14]...), []byte(probeMagic+" 0123456789abcdef dmz")...), false},
		{"short", f[:10], false},
	} {
		n, r, ok := decodeProbe(tc.frame)
		if ok != tc.ok || ok && (n != "0123456789abcdef" || r != RoleHA) {
			t.Errorf("%s: %q %q %v", tc.name, n, r, ok)
		}
	}
}

// R-CLI-78. TestMatch_RCLI78_OneNICPerRole: each role must be seen on exactly one NIC of the second box, and no NIC may see two roles.
func TestMatch_RCLI78_OneNICPerRole(t *testing.T) {
	roles := []string{RoleWAN, RoleLAN, RoleHA}
	for _, tc := range []struct {
		name  string
		heard Heard
		want  Match
		prob  string
	}{
		{"all three", Heard{"ens18": {RoleWAN}, "ens19": {RoleLAN}, "ens20": {RoleHA}}, Match{RoleWAN: "ens18", RoleLAN: "ens19", RoleHA: "ens20"}, ""},
		{"HA cable missing", Heard{"ens18": {RoleWAN}, "ens19": {RoleLAN}}, nil, "no NIC of the secondary sees the primary's HA link"},
		{"LAN on two NICs", Heard{"ens18": {RoleWAN}, "ens19": {RoleLAN}, "ens21": {RoleLAN}, "ens20": {RoleHA}}, nil, "seen on ens19 and ens21"},
		{"bridged segments", Heard{"ens18": {RoleLAN, RoleWAN}, "ens20": {RoleHA}}, nil, "those segments are bridged"},
	} {
		m, probs := matchNICs(tc.heard, roles)
		got := strings.Join(probs, "\n")
		if tc.prob == "" && (got != "" || fmt.Sprint(m) != fmt.Sprint(tc.want)) || tc.prob != "" && !strings.Contains(got, tc.prob) {
			t.Errorf("%s: match %v problems %q", tc.name, m, got)
		}
	}
}

const sampleFacts = `##hostname
fw-b
##arch
x86_64
##kernel
6.18.1-arch1-1
##pacman
/usr/bin/pacman
##link
[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP"],"mtu":65536,"operstate":"UNKNOWN","link_type":"loopback","address":"00:00:00:00:00:00"},
 {"ifindex":2,"ifname":"ens18","flags":["BROADCAST","UP","LOWER_UP"],"mtu":1500,"operstate":"UP","link_type":"ether","address":"52:54:00:aa:00:02"},
 {"ifindex":3,"ifname":"ens19","flags":["BROADCAST"],"mtu":1500,"operstate":"DOWN","link_type":"ether","address":"52:54:00:bb:00:02"},
 {"ifindex":4,"ifname":"ens20","flags":["BROADCAST"],"mtu":9000,"operstate":"DOWN","link_type":"ether","address":"52:54:00:cc:00:02"}]
##addr
[{"ifname":"ens18","addr_info":[{"family":"inet","local":"192.0.2.50","prefixlen":24}]}]
##time
%d
##ntp
yes
##df
/dev/vda2 20000000 3000000 16000000 16%% /
##gateway
##dmzd
##uid
1000
##sudo
##end
`

// R-CLI-76. TestFacts_RCLI76_ReadAndPreChecks: the read-only answer is parsed, and the second box is refused when it is not a fresh Arch box of the
// same architecture with three NICs and a clock close to this node's.
func TestFacts_RCLI76_ReadAndPreChecks(t *testing.T) {
	now := int64(1_800_000_000)
	f, err := parseFacts(fmt.Sprintf(sampleFacts, now))
	if err != nil {
		t.Fatal(err)
	}
	if f.Hostname != "fw-b" || len(f.Ethers()) != 3 || f.Root || f.SudoNoPasswd || f.Dmzd != "" || f.FreeKB != 16000000 {
		t.Fatalf("facts: %+v", f)
	}
	if n, _ := f.NIC("ens18"); len(n.Addrs) != 1 || n.Addrs[0] != "192.0.2.50/24" || !n.Carrier() {
		t.Errorf("ens18: %+v", n)
	}
	if _, err := parseFacts("##hostname\nx\n"); err == nil {
		t.Error("a cut answer was accepted")
	}
	for _, tc := range []struct {
		name  string
		tweak func(*Facts)
		arch  string
		skew  int64
		force bool
		want  string // a FAIL text, or "" for no failure
	}{
		{"fresh box", nil, "x86_64", 0, false, ""},
		{"no pacman", func(f *Facts) { f.Pacman = false }, "x86_64", 0, false, "has no pacman"},
		{"other arch", nil, "aarch64", 0, false, "CPU architecture x86_64 differs"},
		{"configured", func(f *Facts) { f.HasConfig = true }, "x86_64", 0, false, "not a fresh box"},
		{"configured, forced", func(f *Facts) { f.HasConfig = true }, "x86_64", 0, true, ""},
		{"clock far off", nil, "x86_64", 120, false, "the clocks differ by 120 s"},
		{"clock a little off", nil, "x86_64", 10, false, ""},
		{"two NICs", func(f *Facts) { f.NICs = f.NICs[:3] }, "x86_64", 0, false, "needs three"},
	} {
		g := f
		g.NICs = append([]NIC{}, f.NICs...)
		if tc.tweak != nil {
			tc.tweak(&g)
		}
		ls := preChecks(g, tc.arch, now+tc.skew, tc.force)
		var fails []string
		for _, l := range ls {
			if l.Level == Fail {
				fails = append(fails, l.Text)
			}
		}
		got := strings.Join(fails, "\n")
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s: fails %q", tc.name, got)
		}
	}
}

// R-CLI-76. TestTarget_RCLI76_LoginAndHost: LOGIN@HOST, a bare host with the sudo user as login, and what could be taken for an ssh option.
func TestTarget_RCLI76_LoginAndHost(t *testing.T) {
	for _, tc := range []struct{ in, sudo, login, host string }{
		{"admin@10.0.0.5", "joshua", "admin", "10.0.0.5"},
		{"fw-b.lan", "joshua", "joshua", "fw-b.lan"},
		{"fw-b", "", "root", "fw-b"},
		{"-oProxyCommand=x", "joshua", "", ""},
		{"admin@-x", "joshua", "", ""},
		{"", "joshua", "", ""},
	} {
		l, h, err := parseTarget(tc.in, tc.sudo)
		if (tc.host == "") != (err != nil) || l != tc.login || h != tc.host {
			t.Errorf("%q: %q %q %v", tc.in, l, h, err)
		}
	}
}

// R-CLI-77. TestRepo_RCLI77_SectionsCopied: only the [dmzd...] sections of pacman.conf are copied to the second box.
func TestRepo_RCLI77_SectionsCopied(t *testing.T) {
	conf := "[options]\nHoldPkg = pacman\n\n[core]\nInclude = /etc/pacman.d/mirrorlist\n\n[dmzd-testing]\nServer = https://example.net/arch/dmzd-testing/x86_64\n\n[extra]\nInclude = /etc/pacman.d/mirrorlist\n"
	got := repoSections(conf)
	if got != "[dmzd-testing]\nServer = https://example.net/arch/dmzd-testing/x86_64\n\n" {
		t.Errorf("sections: %q", got)
	}
}

// ---- the bring-up against a fake second box

type event struct{ log []string }

var evMu sync.Mutex

func (e *event) add(s string) { evMu.Lock(); e.log = append(e.log, s); evMu.Unlock() }

func (e *event) index(sub string) int {
	evMu.Lock()
	defer evMu.Unlock()
	for i, s := range e.log {
		if strings.Contains(s, sub) {
			return i
		}
	}
	return -1
}

type fakeRemote struct {
	ev     *event
	answer func(cmd string, stdin []byte) (string, error)
}

func (f *fakeRemote) Run(_ context.Context, cmd string, stdin []byte, sudo bool) (string, string, error) {
	f.ev.add("remote: " + cmd)
	o, err := f.answer(cmd, stdin)
	if err != nil {
		return o, "", err
	}
	return o, "", nil
}
func (f *fakeRemote) Dest() string { return "192.168.255.2" }
func (f *fakeRemote) Close()       {}

// pairEnv is a converted standalone example on a temporary root, ready for bringUp.
func pairEnv(t *testing.T, ev *event, remote func(string, []byte) (string, error)) (*adder, *apply.FakeRunner, *bytes.Buffer) {
	t.Helper()
	b, err := os.ReadFile("../../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	path := filepath.Join(root, "etc/dmz/gateway.yml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := cli.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(cfg)
	if err != nil {
		t.Fatal(err)
	}
	conv, err := ha.Convert(cfg, ha.ConvertOpts{Shape: "shared", HANIC: "aa:bb:cc:dd:ee:03", SecWANMAC: "52:54:00:aa:00:02", SecLANMAC: "52:54:00:bb:00:02",
		SecHAMAC: "52:54:00:cc:00:02", Preempt: true, WANDHCP: true})
	if err != nil {
		t.Fatal(err)
	}
	pm, _ := model.Resolve(conv.Primary)
	sm, _ := model.Resolve(conv.Secondary)
	ptext, _ := ha.DumpPair(conv.Primary, "PRIMARY", path)
	stext, _ := ha.DumpPair(conv.Secondary, "SECONDARY", path)
	run := &apply.FakeRunner{}
	vip := pm.Ha.VipLan.Addr.String()
	run.On(`^ip -4 -o addr show$`, apply.Result{Stdout: "3: lan0    inet " + vip + "/24 scope global lan0\n4: " + pm.Wan.Name + "    inet 198.51.100.140/24 scope global dynamic " + pm.Wan.Name + "\n"})
	run.On(`^ip -4 route show default$`, apply.Result{Stdout: "default via 198.51.100.1 dev " + pm.Wan.Name + "\n"})
	run.On(`dmzctl ha pair`, apply.Result{Stdout: "peer          fw-b\ncode          341 724\npinned.\n"})
	run.On(`^dmzctl ha status$`, apply.Result{Stdout: "peer 192.168.255.2 reachable on ha0\n"})
	if err := os.MkdirAll(filepath.Join(root, "run/dmz"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, haState), []byte("MASTER\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run.OnFunc(`^systemctl stop dmz-ha-add-revert.timer$`, func() apply.Result { ev.add("local: stop the dead-man"); return apply.Result{} })
	run.OnFunc(`^systemd-run --unit=dmz-ha-add-revert`, func() apply.Result { ev.add("local: arm the dead-man"); return apply.Result{} })
	old := linkPeer
	linkPeer = func(*adder) error { ev.add("local: link the API"); return nil } // the core is tested in internal/ctl/hapeer
	t.Cleanup(func() { linkPeer = old })
	out := &bytes.Buffer{}
	vars := map[string]string{"DMZ_ROOT": root, "DMZ_CONFIG": path}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: out, Stdin: strings.NewReader(""), Env: func(k string) string { return vars[k] }, Runner: run,
		Now: time.Now, Ctx: context.Background()}
	x := &adder{c: c, path: path, cfg: cfg, m: m, host: "192.0.2.50", conv: conv, pm: pm, sm: sm, ptext: ptext, stext: stext, window: 20,
		haLocal: netip.PrefixFrom(pm.Ha.Link.Addr.Addr, pm.Ha.Link.Addr.Net.Bits()), haPeer: pm.Ha.Peer, in: bufio.NewReader(strings.NewReader("")),
		r: &fakeRemote{ev: ev, answer: remote}}
	return x, run, out
}

func fastPolls(t *testing.T) {
	t.Helper()
	pe, sw := pollEvery, settleWait
	pollEvery, settleWait = time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { pollEvery, settleWait = pe, sw })
}

func fakeApply(t *testing.T, ev *event, rc func(doc string) int) {
	t.Helper()
	old := applyDoc
	applyDoc = func(c *cli.Ctx, doc []byte, o cli.ApplyOpts) int {
		which := "standalone"
		if strings.Contains(string(doc), "the PRIMARY file") {
			which = "primary"
		}
		if strings.Join(o.Vars, ",") != "dmz_rename_links=true" {
			t.Errorf("the %s apply does not rename the NICs: %v", which, o.Vars)
		}
		ev.add("local: apply " + which)
		return rc(which)
	}
	t.Cleanup(func() { applyDoc = old })
}

// goodRemote is a second box that does everything right: held in maintenance (FAULT) from --receive until `ha maintenance off`, then BACKUP (Q-HA-37).
func goodRemote(cmd string, stdin []byte) (string, error) { return newSecond()(cmd, stdin) }

func newSecond() func(string, []byte) (string, error) {
	var mu sync.Mutex
	held := true
	return func(cmd string, _ []byte) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasPrefix(cmd, "dmzctl host status"):
			return "state        done\n", nil
		case strings.Contains(cmd, "dmzctl ha pair"):
			return "peer          fw-a\ncode          341 724\npinned.\n", nil
		case cmd == "dmzctl ha maintenance off":
			held = false
		case strings.HasPrefix(cmd, "cat /run/dmz/ha.state"):
			if held {
				return "FAULT\nmaintenance  ON (this node is demoted)\npeer 192.168.255.1 reachable on ha0\n", nil
			}
			return "BACKUP\nmaintenance  off\npeer 192.168.255.1 reachable on ha0\n", nil
		}
		return "", nil
	}
}

// R-CLI-80. TestBringUp_RCLI80_SafeOrder: the dead-man is armed before the primary's apply, the second box receives its config and secrets and takes
// over, both pair, and this node's timer is cancelled before the second box confirms (a confirmed lone secondary beside a reverted primary would raise
// the LAN address twice).
func TestBringUp_RCLI80_SafeOrder(t *testing.T) {
	fastPolls(t)
	ev := &event{}
	fakeApply(t, ev, func(string) int { return 0 })
	var recv receive
	second := newSecond()
	x, _, out := pairEnv(t, ev, func(cmd string, stdin []byte) (string, error) {
		if cmd == "dmzctl ha add --receive" {
			if err := json.Unmarshal(stdin, &recv); err != nil {
				return "", err
			}
		}
		return second(cmd, stdin)
	})
	if rc := x.bringUp(); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, out)
	}
	order := []string{"local: arm the dead-man", "local: apply primary", "remote: dmzctl ha add --receive", "remote: dmzctl host takeover --rename-links --window 20",
		"remote: systemctl stop dmz-ha-guard; dmzctl ha pair", "remote: dmzctl apply -e dmz_rename_links=true", "local: stop the dead-man", "remote: dmzctl host confirm",
		"remote: dmzctl ha maintenance off"}
	last := -1
	for _, step := range order {
		i := ev.index(step)
		if i <= last {
			t.Fatalf("%q at %d, after %d: %v", step, i, last, ev.log)
		}
		last = i
	}
	if ev.index("apply standalone") >= 0 {
		t.Errorf("reverted on success: %v", ev.log)
	}
	if !strings.Contains(recv.Doc, "the SECONDARY file") || len(recv.Hashes) < 2 || recv.From != x.haLocal.Addr().String() {
		t.Errorf("what the second box received: from %q, %d hashes, doc %q", recv.From, len(recv.Hashes), recv.Doc[:60])
	}
	if st, _ := os.ReadFile(filepath.Join(x.c.Env("DMZ_ROOT"), StandaloneFile)); !strings.Contains(string(st), "hostname:") {
		t.Errorf("the standalone document was not kept for --revert")
	}
	// Q-HA-36: the journal is on here and the second box is told to switch its own on
	if !recv.Journal || !journal.Enabled(x.c.Env("DMZ_ROOT"), nil) {
		t.Errorf("journal: sent %v, on here %v", recv.Journal, journal.Enabled(x.c.Env("DMZ_ROOT"), nil))
	}
	if ev.index(stopSecondCmd) >= 0 || ev.index("host rollback") >= 0 {
		t.Errorf("the second box was stopped on success: %v", ev.log)
	}
}

// R-OVL-5. TestBringUp_ROVL5_LinksTheAPIAfterTheRelease: the admin overlay and admin.peer come last, after the second box is released; a failure there leaves
// the pair as it is (no revert, no rollback of the second box), says what to run, and returns 1.
func TestBringUp_ROVL5_LinksTheAPIAfterTheRelease(t *testing.T) {
	for _, fail := range []bool{false, true} {
		fastPolls(t)
		ev := &event{}
		fakeApply(t, ev, func(string) int { return 0 })
		x, _, out := pairEnv(t, ev, newSecond())
		linkPeer = func(*adder) error {
			ev.add("local: link the API")
			if fail {
				return fmt.Errorf("no WireGuard handshake")
			}
			return nil
		}
		rc := x.bringUp()
		if r, l := ev.index("remote: dmzctl ha maintenance off"), ev.index("local: link the API"); r < 0 || l < r {
			t.Fatalf("the link at %d, the release at %d: %v", l, r, ev.log)
		}
		switch {
		case !fail && rc != 0:
			t.Errorf("rc %d\n%s", rc, out)
		case fail && (rc != 1 || !strings.Contains(out.String(), "dmzctl ha peer setup") || ev.index("local: apply standalone") >= 0 || ev.index("host rollback") >= 0):
			t.Errorf("a failed link must leave the pair and say what to run: rc %d, %v\n%s", rc, ev.log, out)
		}
	}
}

// Q-HA-36. TestBringUp_QHA36_NoJournalLeavesBothAsTheyWere: with --no-journal neither box's journal is switched on.
func TestBringUp_QHA36_NoJournalLeavesBothAsTheyWere(t *testing.T) {
	fastPolls(t)
	ev := &event{}
	fakeApply(t, ev, func(string) int { return 0 })
	var recv receive
	second := newSecond()
	x, _, out := pairEnv(t, ev, func(cmd string, stdin []byte) (string, error) {
		if cmd == "dmzctl ha add --receive" {
			_ = json.Unmarshal(stdin, &recv)
		}
		return second(cmd, stdin)
	})
	x.noJournal = true
	if rc := x.bringUp(); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, out)
	}
	if recv.Journal || journal.Enabled(x.c.Env("DMZ_ROOT"), nil) || !strings.Contains(x.journalNote(), "--no-journal") {
		t.Errorf("journal switched on despite --no-journal: sent %v, here %v", recv.Journal, journal.Enabled(x.c.Env("DMZ_ROOT"), nil))
	}
}

// Q-HA-37. TestBringUp_QHA37_SecondBoxHeldUntilConfirmed: the second box must stay held (in maintenance, never MASTER) until its confirm; one that is
// MASTER before it stops the run and is stopped and rolled back before this node reverts. A second box that is not released after its confirm is said.
func TestBringUp_QHA37_SecondBoxHeldUntilConfirmed(t *testing.T) {
	fastPolls(t)
	t.Run("MASTER before the confirm", func(t *testing.T) {
		ev := &event{}
		fakeApply(t, ev, func(string) int { return 0 })
		second := newSecond()
		x, _, out := pairEnv(t, ev, func(cmd string, stdin []byte) (string, error) {
			if strings.HasPrefix(cmd, "cat /run/dmz/ha.state") {
				return "MASTER\nmaintenance  off\npeer 192.168.255.1 reachable on ha0\n", nil
			}
			return second(cmd, stdin)
		})
		if rc := x.bringUp(); rc == 0 {
			t.Fatal("rc 0")
		}
		if !strings.Contains(out.String(), "the second box is MASTER") || ev.index("remote: dmzctl host confirm") >= 0 ||
			ev.index("remote: dmzctl host rollback") > ev.index("local: apply standalone") || ev.index("remote: dmzctl host rollback") < 0 {
			t.Errorf("events %v\n%s", ev.log, out)
		}
	})
	t.Run("not released after the confirm", func(t *testing.T) {
		ev := &event{}
		fakeApply(t, ev, func(string) int { return 0 })
		second := newSecond()
		x, _, out := pairEnv(t, ev, func(cmd string, stdin []byte) (string, error) {
			if cmd == "dmzctl ha maintenance off" {
				return "", errors.New("exit status 1")
			}
			return second(cmd, stdin)
		})
		if rc := x.bringUp(); rc == 0 {
			t.Fatal("rc 0")
		}
		if !strings.Contains(out.String(), "is not standing by") || ev.index("local: apply standalone") >= 0 || ev.index("host rollback") >= 0 {
			t.Errorf("a confirmed pair must not be undone: %v\n%s", ev.log, out)
		}
	})
}

// R-CLI-80, Q-HA-37. TestBringUp_RCLI80_FailureRollsBackTheSecondBoxFirst: a failure after the second box's takeover started stops it (held, HA services
// stopped) and rolls it back over the session before this node reverts; before its takeover nothing runs there to stop. A session that is gone is said
// in capitals with what to do at the second box's console (report-73: the unconfirmed second box held the LAN address and the WAN for its whole window).
func TestBringUp_RCLI80_FailureRollsBackTheSecondBoxFirst(t *testing.T) {
	fastPolls(t)
	for _, tc := range []struct {
		name     string
		fail     string
		stopped  bool
		sessionX bool
		want     string
	}{
		{"pairing fails", "dmzctl ha pair", true, false, "the second box is stopped and rolled back"},
		{"takeover does not finish", "dmzctl host status", true, false, "the second box is stopped and rolled back"},
		{"receive refused", "dmzctl ha add --receive", false, false, "had not taken over"},
		{"session gone", "dmzctl ha pair", true, true, "THE SECOND BOX COULD NOT BE STOPPED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := &event{}
			fakeApply(t, ev, func(string) int { return 0 })
			second := newSecond()
			x, _, out := pairEnv(t, ev, func(cmd string, stdin []byte) (string, error) {
				switch {
				case strings.Contains(cmd, tc.fail):
					if tc.fail == "dmzctl host status" {
						return "state        failed\n", nil
					}
					return "", errors.New("exit status 1")
				case tc.sessionX && strings.HasPrefix(cmd, "echo 1 >"):
					return "", errors.New("connection closed")
				}
				return second(cmd, stdin)
			})
			if rc := x.bringUp(); rc == 0 {
				t.Fatal("rc 0")
			}
			stop, rb, local := ev.index("remote: "+stopSecondCmd),
				ev.index("remote: dmzctl host rollback"), ev.index("local: apply standalone")
			switch {
			case !strings.Contains(out.String(), tc.want), local < 0, ev.index("remote: dmzctl host confirm") >= 0:
				t.Errorf("events %v\n%s", ev.log, out)
			case tc.stopped && (stop < 0 || stop > local):
				t.Errorf("the second box was not stopped before this node reverted: %v", ev.log)
			case tc.stopped && !tc.sessionX && (rb < stop || rb > local):
				t.Errorf("the second box was not rolled back before this node reverted: %v", ev.log)
			case !tc.stopped && stop >= 0:
				t.Errorf("stopped a second box that had not taken over: %v", ev.log)
			}
		})
	}
}

// R-CLI-80. TestBringUp_RCLI80_FailureRevertsAndNeverConfirms: a step that fails after the primary's apply puts this node back at once and never confirms
// the second box (its takeover window rolls it back).
func TestBringUp_RCLI80_FailureRevertsAndNeverConfirms(t *testing.T) {
	fastPolls(t)
	for _, tc := range []struct {
		name string
		fail string
		want string
	}{
		{"receive refused", "dmzctl ha add --receive", "did not take its config and secrets"},
		{"takeover refused", "dmzctl host takeover", "takeover on the second box did not start"},
		{"pair codes differ", "dmzctl ha pair", "the pairing codes differ"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := &event{}
			fakeApply(t, ev, func(string) int { return 0 })
			x, _, out := pairEnv(t, ev, func(cmd string, stdin []byte) (string, error) {
				if strings.Contains(cmd, tc.fail) {
					if tc.fail == "dmzctl ha pair" {
						return "code          999 000\n", nil
					}
					return "", errors.New("exit status 1")
				}
				return goodRemote(cmd, stdin)
			})
			if rc := x.bringUp(); rc == 0 {
				t.Fatal("rc 0")
			}
			if !strings.Contains(out.String(), tc.want) || ev.index("local: apply standalone") < 0 || ev.index("remote: dmzctl host confirm") >= 0 {
				t.Errorf("events %v\n%s", ev.log, out)
			}
		})
	}
}

// R-CLI-80. TestBringUp_RCLI80_PrimaryMustBecomeActive: a primary that does not raise the LAN address after its apply is reverted before the second box
// is touched.
func TestBringUp_RCLI80_PrimaryMustBecomeActive(t *testing.T) {
	fastPolls(t)
	ev := &event{}
	fakeApply(t, ev, func(string) int { return 0 })
	x, run, out := pairEnv(t, ev, goodRemote)
	run.On(`^ip -4 -o addr show$`, apply.Result{Stdout: "3: lan0    inet 10.10.0.2/24 scope global lan0\n"})
	if rc := x.bringUp(); rc == 0 {
		t.Fatal("rc 0")
	}
	if !strings.Contains(out.String(), "did not become active") || ev.index("apply standalone") < 0 || ev.index("remote:") >= 0 {
		t.Errorf("events %v\n%s", ev.log, out)
	}
	// report-73: the VIP is the standalone address, so it is up before keepalived holds it; keepalived must say MASTER too
	ev2 := &event{}
	x2, _, out2 := pairEnv(t, ev2, goodRemote)
	if err := os.WriteFile(filepath.Join(x2.c.Env("DMZ_ROOT"), haState), []byte("BACKUP\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rc := x2.bringUp(); rc == 0 || !strings.Contains(out2.String(), "keepalived is not MASTER") {
		t.Errorf("rc %d\n%s", rc, out2)
	}
}

// R-CLI-79. TestReceive_RCLI79_DocAndSecretsIdentical: the second box writes its document and the primary's secrets, and refuses a secret whose hash
// differs from the primary's.
func TestReceive_RCLI79_DocAndSecretsIdentical(t *testing.T) {
	ev := &event{}
	x, _, _ := pairEnv(t, ev, goodRemote)
	if _, err := bootstrap.EnsurePrimarySecrets(x.c, x.pm); err != nil {
		t.Fatal(err)
	}
	bundle, hashes, err := bootstrap.PrimaryBundle(x.c, x.pm, x.conv.Secondary)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		tweak func(map[string]string)
		want  string
	}{
		{"identical", nil, ""},
		{"a hash differs", func(h map[string]string) { h["secret"] = strings.Repeat("0", 64) }, "NOT identical"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := map[string]string{}
			for k, v := range hashes {
				h[k] = v
			}
			if tc.tweak != nil {
				tc.tweak(h)
			}
			raw, _ := json.Marshal(receive{Doc: x.stext, Bundle: bundle, Hashes: h, From: "192.168.255.1", Journal: true})
			root := t.TempDir()
			path := filepath.Join(root, "etc/dmz/gateway.yml")
			out := &bytes.Buffer{}
			vars := map[string]string{"DMZ_ROOT": root, "DMZ_CONFIG": path}
			c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: out, Stdin: bytes.NewReader(raw), Env: func(k string) string { return vars[k] },
				Runner: &apply.FakeRunner{}, Now: time.Now, Ctx: context.Background()}
			rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{{Name: "ha", Subs: []*cli.Spec{Spec()}}}}, []string{"ha", "add", "--receive"})
			if tc.want == "" {
				doc, _ := os.ReadFile(path)
				sec, err := os.Stat(filepath.Join(root, x.sm.Ha.SecretFile))
				if rc != 0 || string(doc) != x.stext || err != nil || sec.Mode().Perm() != 0o600 {
					t.Fatalf("rc %d, doc written %v, secret %v\n%s", rc, string(doc) == x.stext, err, out)
				}
				// Q-HA-37: held in maintenance before the takeover; Q-HA-36: the journal is on before the takeover
				if hold, _ := os.ReadFile(filepath.Join(root, "run/dmz/ha.maint")); string(hold) != "1\n" || !journal.Enabled(root, nil) {
					t.Errorf("hold %q, journal %v", hold, journal.Enabled(root, nil))
				}
				return
			}
			if rc == 0 || !strings.Contains(out.String(), tc.want) {
				t.Errorf("rc %d\n%s", rc, out)
			}
		})
	}
}

// R-CLI-80. TestRevert_RCLI80_StandaloneBack: --revert applies the kept standalone document with the NICs renamed back and stops the timer.
func TestRevert_RCLI80_StandaloneBack(t *testing.T) {
	ev := &event{}
	fakeApply(t, ev, func(string) int { return 0 })
	x, run, _ := pairEnv(t, ev, goodRemote)
	if err := revert(x.c); err == nil || !strings.Contains(err.Error(), "no standalone config") {
		t.Fatalf("without a kept document: %v", err)
	}
	p := filepath.Join(x.c.Env("DMZ_ROOT"), StandaloneFile)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	standalone, _ := os.ReadFile(x.path)
	if err := os.WriteFile(p, standalone, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := revert(x.c); err != nil {
		t.Fatal(err)
	}
	if ev.index("local: apply standalone") < 0 || len(run.Ran("systemctl stop dmz-ha-add-revert.timer")) == 0 {
		t.Errorf("events %v, ran %v", ev.log, run.Log)
	}
	// V16: keepalived stops before the standalone apply (its exit would delete the VIP, which is the standalone LAN address)
	stop, reconf := -1, -1
	for i, l := range run.Log {
		if strings.HasPrefix(l, "systemctl stop dmz-ha-guard.service keepalived.service") {
			stop = i
		}
		if strings.HasPrefix(l, "networkctl reconfigure") {
			reconf = i
		}
	}
	if stop < 0 || reconf < stop {
		t.Errorf("the HA services are not stopped first, or networkd does not reconfigure after: %v", run.Log)
	}
}

// R-CLI-76. TestSameBox_RCLI76_TheTargetIsNotThisBox: a second box with one of this box's MACs is this box itself.
func TestSameBox_RCLI76_TheTargetIsNotThisBox(t *testing.T) {
	f, err := parseFacts(fmt.Sprintf(sampleFacts, 1))
	if err != nil {
		t.Fatal(err)
	}
	local := map[string]NIC{RoleWAN: {Name: "wan0", MAC: "52:54:00:aa:00:01"}, RoleLAN: {Name: "lan0", MAC: "52:54:00:bb:00:01"}}
	if got := sameBox(f, local); got != "" {
		t.Errorf("another box taken for this one: %q", got)
	}
	local[RoleHA] = NIC{Name: "eth2", MAC: "52:54:00:CC:00:02"}
	if got := sameBox(f, local); !strings.Contains(got, "eth2") {
		t.Errorf("this box not recognised: %q", got)
	}
}

// planEnv is the standalone example (plus extra) on a temporary root with a fake `ip -j link`: its WAN and LAN NICs and one free physical NIC.
func planEnv(t *testing.T, extra string) (*bytes.Buffer, func(args ...string) int) {
	t.Helper()
	b, err := os.ReadFile("../../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	return planEnvWith(t, string(b)+extra)
}

func planEnvWith(t *testing.T, doc string) (*bytes.Buffer, func(args ...string) int) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "etc/dmz/gateway.yml")
	if err := os.MkdirAll(filepath.Join(root, "sys/class/net/eth2/device"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	run := &apply.FakeRunner{}
	run.On(`^ip -j link show$`, apply.Result{Stdout: `[{"ifname":"wan0","address":"aa:bb:cc:dd:ee:01","link_type":"ether","operstate":"UP","mtu":1500},` +
		`{"ifname":"lan0","address":"aa:bb:cc:dd:ee:02","link_type":"ether","operstate":"UP","mtu":1500},` +
		`{"ifname":"eth2","address":"aa:bb:cc:dd:ee:03","link_type":"ether","operstate":"DOWN","mtu":1500}]`})
	out := &bytes.Buffer{}
	vars := map[string]string{"DMZ_ROOT": root, "DMZ_CONFIG": path}
	return out, func(args ...string) int {
		out.Reset()
		c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: out, Stdin: strings.NewReader(""), Env: func(k string) string { return vars[k] }, Runner: run,
			Now: time.Now, Ctx: context.Background()}
		return cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{{Name: "ha", Subs: []*cli.Spec{planSpec()}}}}, append([]string{"ha", "plan"}, args...))
	}
}

// R-CLI-81. TestPlan_RCLI81_TheDocument: the plan names today's blockers, and once the conversion is possible, both nodes' addresses, the VIP, the
// renames, the outside to-dos and the way back, without changing the configuration.
func TestPlan_RCLI81_TheDocument(t *testing.T) {
	out, plan := planEnv(t, "")
	if rc := plan(); rc != 0 || !strings.Contains(out.String(), "## 1. Blockers") || !strings.Contains(out.String(), "needs the WAN on DHCP") ||
		strings.Contains(out.String(), "## 2. Addresses") {
		t.Fatalf("a static WAN: rc %d\n%s", rc, out)
	}
	if rc := plan("--wan-dhcp"); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, out)
	}
	doc := out.String()
	for _, want := range []string{"None: the conversion is possible", "| hostname | fw-a | fw-a-b |", "10.10.0.1/24 (the clients' gateway", "HA NIC is `eth2` (aa:bb:cc:dd:ee:03)",
		"becomes `wan0p`", "keepalived", "```diff", "## 5. The change, and the way back", "Not read. `dmzctl ha plan LOGIN@HOST`"} {
		if !strings.Contains(doc, want) {
			t.Errorf("the plan lacks %q:\n%s", want, doc)
		}
	}
	if strings.Contains(doc, "point each relay") {
		t.Errorf("a relay to-do without relays")
	}
}

// R-CLI-81. TestPlan_RCLI81_RelaysTodo: a zone with relay subnets gets the to-do to point the relays at both nodes' own LAN addresses.
func TestPlan_RCLI81_RelaysTodo(t *testing.T) {
	b, _ := os.ReadFile("../../../reference/examples/gateway-standalone.yml")
	doc := strings.Replace(string(b), "    lease_time: 3600\n", "    lease_time: 3600\n    relay_subnets:\n      - {subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9}\n", 1)
	if doc == string(b) {
		t.Fatal("example changed")
	}
	out, plan := planEnvWith(t, doc+"\nschema_version: 2\n")
	if rc := plan("--wan-dhcp"); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, out)
	}
	if !strings.Contains(out.String(), "point each relay at BOTH nodes' own LAN addresses") {
		t.Errorf("no relay to-do:\n%s", out)
	}
}

// TestNetCheck_RCLI78_SecondBoxMayHoldItsOwnAddress: the planned LAN address answering from the second box's own NIC passes; any other MAC fails.
func TestNetCheck_RCLI78_SecondBoxMayHoldItsOwnAddress(t *testing.T) {
	nics := []NIC{{Name: "lan0", MAC: "BC:24:11:8E:AE:6E"}, {Name: "wan0p", MAC: "bc:24:11:01:23:1f"}}
	exit1 := &cli.ExitError{Cmd: "arping", Code: 1}
	reply := func(macs ...string) string {
		var b strings.Builder
		b.WriteString("ARPING 10.76.2.7 from 0.0.0.0 lan0\n")
		for _, m := range macs {
			fmt.Fprintf(&b, "Unicast reply from 10.76.2.7 [%s]  0.6ms\n", m)
		}
		return b.String()
	}
	for _, tc := range []struct {
		name string
		r    cli.Result
		want string
		has  string
	}{
		{"free", cli.Result{Stdout: reply()}, Pass, "is free"},
		{"the second box itself", cli.Result{Stdout: reply("bc:24:11:8e:ae:6e"), Code: 1, Err: exit1}, Pass, "already the second box's (lan0 bc:24:11:8e:ae:6e)"},
		{"another box", cli.Result{Stdout: reply("52:54:00:00:00:99"), Code: 1, Err: exit1}, Fail, "52:54:00:00:00:99, which is not the second box"},
		{"the second box and another", cli.Result{Stdout: reply("bc:24:11:8e:ae:6e", "52:54:00:00:00:99"), Code: 1, Err: exit1}, Fail, "52:54:00:00:00:99"},
		{"a reply for another address", cli.Result{Stdout: "Unicast reply from 10.76.2.9 [bc:24:11:8e:ae:6e]  0.6ms\n", Code: 1, Err: exit1}, Fail, "something else uses it"},
		{"arping broken", cli.Result{Code: 2, Err: &cli.ExitError{Cmd: "arping", Code: 2}}, Warn, "could not check"},
	} {
		got := lanAddrLine("10.76.2.7", tc.r, nics)
		if got.Level != tc.want || !strings.Contains(got.Text, tc.has) {
			t.Errorf("%s: got %v %q, want %v containing %q", tc.name, got.Level, got.Text, tc.want, tc.has)
		}
	}
}

// R-CLI-83 (report-76). TestPlan_RCLI83_BGPPeersTodo: routing.bgp, like the bird: block, gets the to-do for its peers, which names both nodes' own
// addresses toward each peer and says that the address the peer has today is now the shared VIP.
func TestPlan_RCLI83_BGPPeersTodo(t *testing.T) {
	b, err := os.ReadFile("../../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	neighbors := func(nbs ...string) string {
		return "routing:\n  bgp:\n    enabled: true\n    asn: 65001\n    neighbors:\n" + "      - " + strings.Join(nbs, "\n      - ") + "\n"
	}
	birdBlock := "bird: {router_id: 10.10.0.1, config_file: /etc/bird/own.conf, local_asn: 65001}\n" +
		"vpn:\n  s2s:\n    transit: 10.98.255.0/30\n    tunnels:\n      - name: branch1\n        listen_port: 51821\n        address: 172.31.1.1/30\n" +
		"        peers:\n          - {name: branch1, ip: 172.31.1.2, public_key: \"+QaGoZrRW1Vvfp45Aejx6bVGxr040UOwzrwnGCTgcAE=\", endpoint: branch.example.net:51821, " +
		"remote_prefixes: [192.168.50.0/24], routing: bird, bgp_asn: 65010}\n"
	tests := []struct {
		name string
		add  string
		want []string
		not  []string
	}{
		{"routing.bgp, a neighbor on the LAN", neighbors("{name: core, address: 10.10.0.9, asn: 65100}"),
			[]string{"on your BGP peer core (10.10.0.9): add both nodes' own addresses, 10.10.0.2 (primary) and 10.10.0.3 (secondary), as neighbors; " +
				"10.10.0.1, the address it peers with today, is now the shared VIP"}, nil},
		{"routing.bgp, a source on the LAN address and one by zone", neighbors("{name: core, address: 10.10.0.9, asn: 65100, source: 10.10.0.1}",
			"{name: edge, address: 10.10.0.10, asn: 65200, source: lan0}"),
			[]string{"on your BGP peer core (10.10.0.9): add both nodes' own addresses, 10.10.0.2 (primary) and 10.10.0.3 (secondary)",
				"on your BGP peer edge (10.10.0.10): add both nodes' own addresses, 10.10.0.2 (primary) and 10.10.0.3 (secondary)"}, nil},
		{"the bird: block", birdBlock,
			[]string{"on the BGP/OSPF peers of your own BIRD configuration (/etc/bird/own.conf): add both nodes' own LAN addresses, 10.10.0.2 (primary) and " +
				"10.10.0.3 (secondary), as neighbors; 10.10.0.1 is now the shared VIP"}, []string{"on your BGP peer "}},
		{"no BGP", "", nil, []string{"BGP peer", "BIRD configuration"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, plan := planEnvWith(t, "schema_version: 2\n"+string(b)+tc.add)
			if rc := plan("--wan-dhcp"); rc != 0 || !strings.Contains(out.String(), "None: the conversion is possible") {
				t.Fatalf("rc %d\n%s", rc, out)
			}
			doc := out.String()
			for _, w := range tc.want {
				if !strings.Contains(doc, w) {
					t.Errorf("the plan lacks %q:\n%s", w, doc)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(doc, n) {
					t.Errorf("the plan has %q:\n%s", n, doc)
				}
			}
		})
	}
}

// R-CLI-79, R-SEC-47 (report-77). TestReceive_RCLI79_CarriesEveryCommonSecret: the second box gets every common secret file its document names (the
// ddns credentials, shared by two names, and the HE update password), identical to the primary's, 0600 in a 0700 directory of its kind; the per-node
// peer API token is never carried; a common secret the primary lacks is reported and not invented.
func TestReceive_RCLI79_CarriesEveryCommonSecret(t *testing.T) {
	const (
		r53   = "/etc/dmz/ddns/route53.secret"
		cf    = "/etc/dmz/ddns/cloudflare.secret"
		he    = "/etc/dmz/he/update.secret"
		token = "/etc/dmz/peer/api.token"
	)
	extra, err := config.Parse([]byte("ddns:\n" +
		"  - {provider: route53, name: a.example.net, secret_file: " + r53 + "}\n" +
		"  - {provider: route53, name: b.example.net, secret_file: " + r53 + "}\n" +
		"  - {provider: cloudflare, name: c.example.net, secret_file: " + cf + "}\n" +
		"ipv6: {mode: tunnel, tunnel: {type: he, server_ipv4: 216.66.22.2, client_ipv6: '2001:470:1f0e:abc::2/64', server_ipv6: '2001:470:1f0e:abc::1', " +
		"update: {tunnel_id: 123456, username: heuser, password_file: " + he + "}}}\n" +
		"admin: {enabled: false, peer: {api_token_file: " + token + "}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	ex := extra.(*config.Map)
	get := func(m *config.Map, k string) any { v, _ := m.Get(k); return v }
	for _, tc := range []struct {
		name    string
		primary map[string]string // the primary's secret files
		tweak   func(map[string]string)
		want    []string // written on the second box
		notHere []string // not on the second box
		says    string
		fails   string
	}{
		{"all there", map[string]string{r53: "AKIA:secret", cf: "cftoken", he: "hepass", token: "the primary's token"}, nil,
			[]string{r53, cf, he}, []string{token}, "", ""},
		{"the primary lacks one", map[string]string{r53: "AKIA:secret", he: "hepass"}, nil,
			[]string{r53, he}, []string{cf, token}, "NOT carried, the primary has none: ddns[2].secret_file (" + cf + ")", ""},
		{"a hash differs", map[string]string{r53: "AKIA:secret", cf: "cftoken", he: "hepass"}, func(h map[string]string) { h["file/"+he] = strings.Repeat("0", 64) },
			nil, nil, "", "NOT identical"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := &event{}
			x, _, _ := pairEnv(t, ev, goodRemote)
			if _, err := bootstrap.EnsurePrimarySecrets(x.c, x.pm); err != nil {
				t.Fatal(err)
			}
			// both documents name the same secret files
			sdoc := x.conv.Secondary
			sdoc.Set("ddns", get(ex, "ddns"))
			sdoc.Set("admin", get(ex, "admin"))
			mp := func(m *config.Map, k string) *config.Map { return get(m, k).(*config.Map) }
			mp(sdoc, "wan").Set("ipv6", get(ex, "ipv6"))
			stext, err := ha.DumpPair(sdoc, "SECONDARY", "test")
			if err != nil {
				t.Fatal(err)
			}
			proot := x.c.Env("DMZ_ROOT")
			for p, v := range tc.primary {
				if err := os.MkdirAll(filepath.Join(proot, filepath.Dir(p)), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(proot, p), []byte(v+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			bundle, hashes, err := bootstrap.PrimaryBundle(x.c, x.pm, sdoc)
			if err != nil {
				t.Fatal(err)
			}
			if tc.tweak != nil {
				tc.tweak(hashes)
			}
			raw, _ := json.Marshal(receive{Doc: stext, Bundle: bundle, Hashes: hashes, From: "192.168.255.1"})
			root := t.TempDir()
			out := &bytes.Buffer{}
			vars := map[string]string{"DMZ_ROOT": root, "DMZ_CONFIG": filepath.Join(root, "etc/dmz/gateway.yml")}
			c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: out, Stdin: bytes.NewReader(raw), Env: func(k string) string { return vars[k] },
				Runner: &apply.FakeRunner{}, Now: time.Now, Ctx: context.Background()}
			rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{{Name: "ha", Subs: []*cli.Spec{Spec()}}}}, []string{"ha", "add", "--receive"})
			if tc.fails != "" {
				if rc == 0 || !strings.Contains(out.String(), tc.fails) {
					t.Errorf("rc %d\n%s", rc, out)
				}
				return
			}
			if rc != 0 {
				t.Fatalf("rc %d\n%s", rc, out)
			}
			for _, p := range tc.want {
				got, err := os.ReadFile(filepath.Join(root, p))
				if err != nil || string(got) != tc.primary[p]+"\n" {
					t.Errorf("%s: %q %v, want the primary's", p, got, err)
					continue
				}
				fi, _ := os.Stat(filepath.Join(root, p))
				di, _ := os.Stat(filepath.Join(root, filepath.Dir(p)))
				if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
					t.Errorf("%s: mode %v, directory %v", p, fi.Mode().Perm(), di.Mode().Perm())
				}
			}
			for _, p := range tc.notHere {
				if _, err := os.Stat(filepath.Join(root, p)); err == nil {
					t.Errorf("%s was carried", p)
				}
			}
			if tc.says != "" && !strings.Contains(out.String(), tc.says) {
				t.Errorf("no %q:\n%s", tc.says, out)
			}
		})
	}
}
