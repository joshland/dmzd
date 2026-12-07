// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll/llsim"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

type env struct {
	t         *testing.T
	root      string
	cfg       string
	out, err  *bytes.Buffer
	run       *apply.FakeRunner
	peer      *llsim.Peer       // the scripted peer of the last `ha pair` (pair_test.go)
	peerTweak func(*llsim.Peer) // set before e.pair to make the peer misbehave
	frozen    time.Time         // when set, the commands run at this time: a test that writes `now` into a status file must not depend on the second changing under it
	socket    string            // the daemon's socket the commands see ("" none; sync_test.go serves a fake one)
	stdin     string            // what the commands read from standard input (takeover_test.go)
	user      string            // SUDO_USER the commands see
}

// freeze makes the commands of this env see `now` as the current time.
func (e *env) freeze(now time.Time) { e.frozen = now }

func newEnv(t *testing.T, example string) *env {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", example))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	cfg := filepath.Join(root, "gateway.yml")
	if err := os.WriteFile(cfg, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, root: root, cfg: cfg, out: &bytes.Buffer{}, err: &bytes.Buffer{}, run: &apply.FakeRunner{}}
}

func (e *env) ctl(args ...string) int {
	e.out.Reset()
	e.err.Reset()
	vars := map[string]string{"DMZ_ROOT": e.root, "DMZ_CONFIG": e.cfg, "SUDO_USER": e.user}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.err, Stdin: strings.NewReader(e.stdin), Env: func(k string) string { return vars[k] }, Runner: e.run, Socket: e.socket,
		Now: func() time.Time {
			if !e.frozen.IsZero() {
				return e.frozen
			}
			return time.Now()
		}, Ctx: context.Background()}
	return cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"ha"}, args...))
}

func (e *env) write(rel, text string) {
	e.t.Helper()
	p := filepath.Join(e.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) read(rel string) string {
	b, _ := os.ReadFile(filepath.Join(e.root, rel))
	return string(b)
}

const ipJ = `[
 {"ifname": "lo", "operstate": "UNKNOWN", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
 {"ifname": "wan0", "operstate": "UP", "addr_info": [{"family": "inet", "local": "203.0.113.2", "prefixlen": 29}, {"family": "inet", "local": "203.0.113.3", "prefixlen": 29}]},
 {"ifname": "lan0", "operstate": "UP", "addr_info": [{"family": "inet", "local": "10.10.0.1", "prefixlen": 24}, {"family": "inet", "local": "10.10.0.254", "prefixlen": 24}, {"family": "inet", "local": "10.10.1.254", "prefixlen": 24}]},
 {"ifname": "ha0", "operstate": "UP", "addr_info": [{"family": "inet", "local": "192.168.255.1", "prefixlen": 30}]}
]`

const ipJBackup = `[
 {"ifname": "wan0", "operstate": "UP", "addr_info": [{"family": "inet", "local": "203.0.113.2", "prefixlen": 29}]},
 {"ifname": "lan0", "operstate": "UP", "addr_info": [{"family": "inet", "local": "10.10.0.1", "prefixlen": 24}]}
]`

const conntrackdOut = "cache internal:\ncurrent active connections:\t\t      42\nconnections created:\t\t      99\tfailed:\t\t       0\n"

func (e *env) haRunner(ip string) {
	e.run.On(`^ip -j addr$`, apply.Result{Stdout: ip})
	e.run.On(`^systemctl is-active keepalived$`, apply.Result{Stdout: "active\n"})
	e.run.On(`^systemctl is-active kea-dhcp4$`, apply.Result{Stdout: "active\n"})
	e.run.On(`^systemctl is-active dmz-ha-guard$`, apply.Result{Stdout: "active\n"})
	e.run.On(`^ping `, apply.Result{Stdout: "1 received"})
	e.run.On(`^conntrackd -C /etc/conntrackd/conntrackd.conf -s$`, apply.Result{Stdout: conntrackdOut})
}

func TestStatus_RCLI26(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.haRunner(ipJ)
	e.write("run/dmz/ha.state", "MASTER\n")
	want := "role         primary\n" +
		"state        MASTER\n" +
		"since        no role change recorded since boot\n" +
		"maintenance  off\n" +
		"keepalived   active\n" +
		"peer         192.168.255.2 reachable on ha0\n" +
		"pairing      not paired: Kea HA and state sync are on the HA address\n" +
		"shared addresses\n" +
		"  lan        10.10.0.254/24       held here on lan0\n" +
		"  wan        203.0.113.3/29       held here on wan0\n" +
		"  secondary  203.0.113.6/29       not on this node\n" +
		"  secondary  10.10.1.254/24       held here on lan0\n" +
		"failover     ready\n" +
		"replication  internal 42, external 0, failed 0\n" +
		"conntrackd\n" +
		"  current active connections:\t\t      42\n" +
		"  connections created:\t\t      99\tfailed:\t\t       0\n" +
		"  cache internal:\n"
	if rc := e.ctl("status"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	// conntrackd lines keep the order of the output
	want = strings.Replace(want, "  current active connections:\t\t      42\n  connections created:\t\t      99\tfailed:\t\t       0\n  cache internal:\n",
		"  cache internal:\n  current active connections:\t\t      42\n  connections created:\t\t      99\tfailed:\t\t       0\n", 1)
	if e.out.String() != want {
		t.Errorf("got\n%q\nwant\n%q", e.out.String(), want)
	}
	if got := e.run.Ran("ping"); len(got) != 1 || got[0] != "ping -c1 -W1 192.168.255.2" {
		t.Errorf("ping: %v", got)
	}
}

func TestStatusInferredBackupPeerDown_RCLI26(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.haRunner(ipJBackup)
	e.run.On(`^ping `, apply.Result{Code: 1})
	e.run.On(`^conntrackd `, apply.Result{Code: 127, Stderr: "no"})
	if rc := e.ctl("status"); rc != 0 {
		t.Fatal(e.err.String())
	}
	for _, s := range []string{"state        BACKUP (inferred from addresses: no state file yet)\n", "NOT reachable on ha0", "not on this node", "conntrackd   not available\n"} {
		if !strings.Contains(e.out.String(), s) {
			t.Errorf("missing %q in\n%s", s, e.out)
		}
	}
	// all shared addresses here and no state file: MASTER, inferred
	e = newEnv(t, "gateway-ha-vpn.yml")
	e.haRunner(strings.Replace(ipJ, `{"family": "inet", "local": "203.0.113.3", "prefixlen": 29}`, `{"family": "inet", "local": "203.0.113.3", "prefixlen": 29}, {"family": "inet", "local": "203.0.113.6", "prefixlen": 29}`, 1))
	e.ctl("status")
	if !strings.Contains(e.out.String(), "state        MASTER (inferred") {
		t.Errorf("%s", e.out)
	}
}

func TestStatusWithoutHA_RCLI26(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	if rc := e.ctl("status"); rc != 0 || e.out.String() != "HA is not configured on this node (node.yml has no enabled ha: block)\n" {
		t.Errorf("rc %d %q", rc, e.out)
	}
	for _, args := range [][]string{{"maintenance", "on"}, {"failover"}} {
		if rc := e.ctl(args...); rc != 1 || e.err.String() != "dmzctl: HA is not configured on this node\n" {
			t.Errorf("%v: rc %d %q", args, rc, e.err)
		}
	}
	if rc := e.ctl("takeback"); rc != 1 || e.err.String() != "dmzctl: takeback needs ha.wan.shared (an HA pair with one shared WAN port)\n" {
		t.Errorf("takeback: rc %d %q", rc, e.err)
	}
}

func TestMaintenance_RCLI26(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.haRunner(ipJ)
	if rc := e.ctl("maintenance", "on"); rc != 0 || e.out.String() != "maintenance on: keepalived re-evaluates priority within a few seconds\n" {
		t.Fatalf("rc %d %q %q", rc, e.out, e.err)
	}
	if e.read("run/dmz/ha.maint") != "1\n" {
		t.Errorf("file %q", e.read("run/dmz/ha.maint"))
	}
	e.write("run/dmz/ha.state", "BACKUP\n")
	e.ctl("status")
	if !strings.Contains(e.out.String(), "maintenance  ON (this node is demoted; `dmzctl ha maintenance off` to clear)\n") {
		t.Errorf("%s", e.out)
	}
	if rc := e.ctl("maintenance", "off"); rc != 0 || e.read("run/dmz/ha.maint") != "0\n" {
		t.Errorf("rc %d %q", rc, e.read("run/dmz/ha.maint"))
	}
	e.ctl("status")
	if !strings.Contains(e.out.String(), "maintenance  off\n") {
		t.Errorf("%s", e.out)
	}
	if rc := e.ctl("maintenance", "maybe"); rc != 2 {
		t.Errorf("rc %d", rc)
	}
	// an unwritable place: a file where the directory should be
	e = newEnv(t, "gateway-ha-vpn.yml")
	e.write("run", "x")
	if rc := e.ctl("maintenance", "on"); rc != 1 || !strings.Contains(e.err.String(), "dmzctl: cannot write "+filepath.Join(e.root, "run/dmz/ha.maint")+": ") || !strings.Contains(e.err.String(), " (run as root)\n") {
		t.Errorf("rc %d %q", rc, e.err)
	}
}

func TestFailover_RCLI26(t *testing.T) {
	var slept int
	var onSleep func(int)
	old := Sleep
	Sleep = func(d time.Duration) {
		slept++
		if d != time.Second {
			t.Errorf("sleep %v", d)
		}
		if onSleep != nil {
			onSleep(slept)
		}
	}
	defer func() { Sleep = old }()

	t.Run("state changes", func(t *testing.T) {
		e := newEnv(t, "gateway-ha-vpn.yml")
		e.write("run/dmz/ha.state", "MASTER\n")
		slept = 0
		onSleep = func(n int) {
			if n == 3 {
				e.write("run/dmz/ha.state", "BACKUP\n")
			}
		}
		rc := e.ctl("failover", "--wait", "10")
		want := "maintenance on: keepalived re-evaluates priority within a few seconds\nfailover complete: this node is now BACKUP\n" +
			"maintenance remains ON; run `dmzctl ha maintenance off` to let this node take over again\n"
		if rc != 0 || e.out.String() != want || slept != 3 || e.read("run/dmz/ha.maint") != "1\n" {
			t.Errorf("rc %d slept %d\n%q", rc, slept, e.out)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		e := newEnv(t, "gateway-ha-vpn.yml")
		e.write("run/dmz/ha.state", "MASTER\n")
		slept, onSleep = 0, nil
		rc := e.ctl("failover", "--wait", "3")
		if rc != 1 || slept != 3 || !strings.Contains(e.out.String(), "still MASTER after 3s; check `dmzctl ha status` and the peer (it may be down or at lower priority)\n") ||
			!strings.HasSuffix(e.out.String(), "maintenance remains ON; run `dmzctl ha maintenance off` to let this node take over again\n") {
			t.Errorf("rc %d slept %d\n%q", rc, slept, e.out)
		}
	})
	t.Run("no state file", func(t *testing.T) {
		e := newEnv(t, "gateway-ha-vpn.yml")
		slept, onSleep = 0, nil
		if rc := e.ctl("failover", "--wait", "2"); rc != 1 || !strings.Contains(e.out.String(), "still unknown after 2s") {
			t.Errorf("rc %d %q", rc, e.out)
		}
	})
	t.Run("already backup", func(t *testing.T) {
		for _, st := range []string{"BACKUP", "FAULT"} {
			e := newEnv(t, "gateway-ha-vpn.yml")
			e.write("run/dmz/ha.state", st+"\n")
			if rc := e.ctl("failover"); rc != 0 || e.out.String() != "this node is already "+st+"; nothing to fail over\n" {
				t.Errorf("rc %d %q", rc, e.out)
			}
			if _, err := os.Stat(filepath.Join(e.root, "run/dmz/ha.maint")); err == nil {
				t.Error("maintenance written")
			}
		}
	})
}

// ---- shared WAN

const nftLeak = `{"nftables": [{"counter": {"family": "inet", "table": "dmz", "name": "NAME", "packets": N, "bytes": 0}}]}`

func counter(name string, n int) apply.Result {
	return apply.Result{Stdout: strings.NewReplacer("NAME", name, "N", fmt.Sprint(n)).Replace(nftLeak)}
}

func sharedEnv(t *testing.T) *env {
	e := newEnv(t, "gateway-ha-shared-wan.yml")
	e.haRunner(ipJ)
	e.run.On(`^conntrackd `, apply.Result{Code: 127, Stderr: "no"})
	e.run.On(`^nft -j list counter inet dmz ha_leak$`, counter("ha_leak", 0))
	e.run.On(`^nft -j list counter inet dmz wan_mcast$`, counter("wan_mcast", 0))
	e.write("run/dmz/ha.state", "MASTER\n")
	return e
}

// guardFile writes the status file of the guard; `now` is the time of the test clock.
func guardFile(e *env, now time.Time, edit func(map[string]any)) {
	n := float64(now.Unix())
	d := map[string]any{"phase": "ready", "hold": false, "reason": "sync complete", "syncing": nil, "ready": true, "ready_since": n - 120, "holder": "self",
		"wan_present": true, "time": n, "mode": "delay", "delay": 300, "delay_base": 300, "window": nil, "takebacks": 1, "max": 3, "period": 3600, "failed": 0,
		"blocked": nil, "lease": map[string]any{"address": "100.64.77.10", "gateway": "100.64.77.1", "expires": n + 500}}
	if edit != nil {
		edit(d)
	}
	b, _ := json.Marshal(d)
	e.write("run/dmz/ha.guard", string(b))
}

func TestStatusShared_RCLI26(t *testing.T) {
	e := sharedEnv(t)
	now := time.Now()
	e.freeze(now)
	guardFile(e, now, nil)
	e.write("run/dmz/ha.pivot", "dir=active\nnotify=1700000000.5\nack=1700000001.1\nms=600\naddr=100.64.77.10\ngw=100.64.77.1\nlease=copied\ngarp=4\n")
	e.write("run/dmz/ha.garp", "4\n")
	if rc := e.ctl("status"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	i := strings.Index(e.out.String(), "shared WAN\n")
	if i < 0 {
		t.Fatalf("no shared block:\n%s", e.out)
	}
	block := e.out.String()[i:]
	var rest []string
	for _, l := range strings.Split(block, "\n") {
		if !strings.HasPrefix(l, "  lease ") && !strings.HasPrefix(l, "  last pivot") {
			rest = append(rest, l)
		}
	}
	want := "shared WAN\n" +
		"  device     wan0 (macvlan on wan0p, MAC 02:dd:7a:00:0a:99) present\n" +
		"  guard      ready\n" +
		"  hold       off (ended: sync complete)\n" +
		"  ready      yes, for 120 s\n" +
		"  wan holder self\n" +
		"  takebacks  1 of 3 automatic in the last 3600 s; mode delay, delay 300 s\n" +
		"  gratuitous ARPs  4 since the last pivot to active\n" +
		"  sync             on\n" +
		"  multicast on the WAN      0 packets dropped\n" +
		"  HA signalling on the WAN  0 packets\n"
	if got := strings.Join(rest, "\n"); got != want {
		t.Errorf("block:\n%s\nwant\n%s", got, want)
	}
	if !strings.Contains(block, "  lease      100.64.77.10 via 100.64.77.1, expires ") || !strings.Contains(block, " (in 4") {
		t.Errorf("lease line:\n%s", block)
	}
	pv := "  last pivot to active at " + time.Unix(1700000000, 0).Format("2006-01-02 15:04:05") + ", 600 ms from the notify to the first DHCP ACK; lease copied; address 100.64.77.10\n"
	if !strings.Contains(block, pv) {
		t.Errorf("pivot line, want %q in\n%s", pv, block)
	}
	if got := e.run.Ran("nft -j list counter"); len(got) != 2 {
		t.Errorf("counters read: %v", got)
	}
}

func TestStatusSharedStates_RCLI26(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name string
		edit func(map[string]any)
		in   []string
		out  []string
	}{
		{"syncing blocked", func(d map[string]any) {
			d["phase"], d["hold"], d["reason"], d["syncing"], d["ready"], d["ready_since"], d["holder"] = "sync", true, "syncing", "conntrack, lease", false, nil, "peer"
			d["blocked"] = "automatic takeback stopped: 3 takebacks within 3600 s"
		}, []string{"  hold       ON: syncing\n", "  syncing    conntrack, lease\n", "  ready      no\n", "  wan holder peer\n", "  takeback   automatic takeback stopped: 3 takebacks within 3600 s\n"}, nil},
		{"stale file", func(d map[string]any) { d["time"] = float64(now.Unix()) - 60 }, []string{"  guard      ready  (status file 60 s old: guard not running?)\n"}, nil},
		{"guard not reloaded", func(d map[string]any) { d["mode"], d["delay_base"] = "manual", nil }, []string{"  STALE      the configuration says takeback delay 300 s, the running guard uses manual: `systemctl reload dmz-ha-guard`\n"}, nil},
		{"backoff is not stale", func(d map[string]any) { d["delay"], d["failed"] = 600, 1 },
			[]string{"mode delay, delay 600 s (doubled 1x after failed takebacks)\n"}, []string{"STALE"}},
		{"lease expired", func(d map[string]any) {
			d["lease"] = map[string]any{"address": "100.64.77.10", "gateway": "", "expires": float64(now.Unix()) - 5}
		}, []string{" via ?, expires ", " (EXPIRED)\n"}, nil},
		{"no lease", func(d map[string]any) { d["lease"] = nil }, []string{"  lease      none yet\n"}, nil},
		{"absent here", func(d map[string]any) { d["wan_present"] = false }, []string{"MAC 02:dd:7a:00:0a:99) absent on this node\n"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := sharedEnv(t)
			e.freeze(now)
			guardFile(e, now, tc.edit)
			if rc := e.ctl("status"); rc != 0 {
				t.Fatalf("rc %d %s", rc, e.err)
			}
			for _, s := range tc.in {
				if !strings.Contains(e.out.String(), s) {
					t.Errorf("missing %q in\n%s", s, e.out)
				}
			}
			for _, s := range tc.out {
				if strings.Contains(e.out.String(), s) {
					t.Errorf("unexpected %q in\n%s", s, e.out)
				}
			}
		})
	}
}

// TestStatusShared_RSW13_HoldOffSaysTheHoldEnded: report-80. With the hold off the guard's reason is why the last hold ended; the field showed
// "hold off (sync bound (60 s) reached, still waiting for kea)" with Kea up, read as a current wait. It is printed as the end of the hold.
func TestStatusShared_RSW13_HoldOffSaysTheHoldEnded(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name, reason string
		hold         bool
		want, not    string
	}{
		{"bound reached, released", "sync bound (60 s) reached, still waiting for kea", false,
			"  hold       off (ended: sync bound (60 s) reached, still waiting for kea)\n", "  hold       off (sync bound"},
		{"no reason", "", false, "  hold       off\n", "(ended: )"},
		{"hold on: the reason is current", "syncing", true, "  hold       ON: syncing\n", "ended"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := sharedEnv(t)
			e.freeze(now)
			guardFile(e, now, func(d map[string]any) { d["reason"], d["hold"] = tc.reason, tc.hold })
			if rc := e.ctl("status"); rc != 0 {
				t.Fatalf("rc %d %s", rc, e.err)
			}
			if out := e.out.String(); !strings.Contains(out, tc.want) || strings.Contains(out, tc.not) {
				t.Errorf("want %q, not %q, in\n%s", tc.want, tc.not, out)
			}
		})
	}
}

func TestStatusSharedNoGuardAndCounters_RCLI26(t *testing.T) {
	e := sharedEnv(t)
	if rc := e.ctl("status"); rc != 0 {
		t.Fatal(e.err.String())
	}
	for _, s := range []string{"  guard      active; no status yet\n", "  last pivot none since boot\n", "  gratuitous ARPs  0 since the last pivot to active\n", "absent on this node\n"} {
		if !strings.Contains(e.out.String(), s) {
			t.Errorf("missing %q in\n%s", s, e.out)
		}
	}
	e = sharedEnv(t)
	e.run.On(`ha_leak$`, counter("ha_leak", 7))
	e.run.On(`wan_mcast$`, apply.Result{Code: 1})
	e.ctl("status")
	for _, s := range []string{"  multicast on the WAN      unknown (nft counter wan_mcast not readable)\n", "  HA signalling on the WAN  7 packets  <-- DEFECT (R-SW-2)\n"} {
		if !strings.Contains(e.out.String(), s) {
			t.Errorf("missing %q in\n%s", s, e.out)
		}
	}
	e.run.On(`wan_mcast$`, counter("wan_mcast", 3))
	e.ctl("status")
	if !strings.Contains(e.out.String(), "  multicast on the WAN      3 packets dropped  <-- something on this box talks multicast to the ISP side\n") {
		t.Errorf("%s", e.out)
	}
	// a static-VIP HA config has no shared block
	e = newEnv(t, "gateway-ha-vpn.yml")
	e.haRunner(ipJ)
	e.ctl("status")
	if strings.Contains(e.out.String(), "shared WAN") || strings.Contains(e.out.String(), "guard") {
		t.Errorf("%s", e.out)
	}
}

// ---- takeback: a fake guard

type fakeGuard struct {
	answers []string
	seen    []string
	dialed  string
	hang    bool
	mu      sync.Mutex
}

func (g *fakeGuard) install(t *testing.T) {
	old := Dial
	t.Cleanup(func() { Dial = old })
	Dial = func(path string) (net.Conn, error) {
		g.dialed = path
		cl, srv := net.Pipe()
		go func() {
			defer srv.Close()
			line, _ := bufio.NewReader(srv).ReadString('\n')
			g.mu.Lock()
			g.seen = append(g.seen, line)
			g.mu.Unlock()
			if g.hang {
				time.Sleep(3 * time.Second)
				return
			}
			if len(g.answers) > 0 {
				a := g.answers[0]
				g.answers = g.answers[1:]
				srv.Write([]byte(a))
			}
		}()
		return cl, nil
	}
}

func TestTakeback_RCLI26(t *testing.T) {
	e := newEnv(t, "gateway-ha-shared-wan.yml")
	g := &fakeGuard{answers: []string{"{\"ok\": true, \"message\": \"takeback requested\"}\n", "{\"ok\": false, \"message\": \"not ready: syncing\"}\n"}}
	g.install(t)
	if rc := e.ctl("takeback"); rc != 0 || e.out.String() != "takeback requested\n" {
		t.Errorf("rc %d %q %q", rc, e.out, e.err)
	}
	if rc := e.ctl("takeback", "--reset"); rc != 1 || e.out.String() != "not ready: syncing\n" {
		t.Errorf("rc %d %q %q", rc, e.out, e.err)
	}
	if len(g.seen) != 2 || g.seen[0] != "{\"cmd\":\"takeback\",\"reset\":false}\n" || g.seen[1] != "{\"cmd\":\"takeback\",\"reset\":true}\n" {
		t.Errorf("requests %q", g.seen)
	}
	if g.dialed != filepath.Join(e.root, "run/dmz/ha-guard.sock") {
		t.Errorf("dialled %q", g.dialed)
	}
}

func TestTakebackErrors_RCLI26(t *testing.T) {
	e := newEnv(t, "gateway-ha-shared-wan.yml")
	sock := filepath.Join(e.root, "run/dmz/ha-guard.sock")
	// no guard: the real dialer, no socket
	if rc := e.ctl("takeback"); rc != 1 || e.err.String() != "dmzctl: cannot reach the HA guard ("+sock+"): No such file or directory; is dmz-ha-guard.service running?\n" {
		t.Errorf("rc %d %q", rc, e.err)
	}
	g := &fakeGuard{answers: []string{"not json\n"}}
	g.install(t)
	if rc := e.ctl("takeback"); rc != 1 || e.err.String() != "dmzctl: the HA guard sent an answer that is not understood\n" {
		t.Errorf("rc %d %q", rc, e.err)
	}
	g = &fakeGuard{} // closes without an answer
	g.install(t)
	if rc := e.ctl("takeback"); rc != 1 || !strings.Contains(e.err.String(), "not understood") {
		t.Errorf("rc %d %q", rc, e.err)
	}
	g = &fakeGuard{answers: []string{"{\"ok\": true}\n"}}
	g.install(t)
	if rc := e.ctl("takeback"); rc != 0 || e.out.String() != "\n" {
		t.Errorf("missing message: rc %d %q", rc, e.out)
	}
}

// TestGuardSocket_RCLI36 talks to a real unix socket.
func TestGuardSocket_RCLI36(t *testing.T) {
	dir, err := os.MkdirTemp("", "dmzha")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	e := newEnv(t, "gateway-ha-shared-wan.yml")
	e.root = dir // short path: unix socket paths are limited to ~100 bytes
	os.WriteFile(filepath.Join(dir, "gateway.yml"), []byte(readFile(t, e.cfg)), 0o644)
	e.cfg = filepath.Join(dir, "gateway.yml")
	os.MkdirAll(filepath.Join(dir, "run/dmz"), 0o755)
	ln, err := net.Listen("unix", filepath.Join(dir, "run/dmz/ha-guard.sock"))
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	// CI 1263: under -race on a loaded runner the product's 2 s dial bound timed out; the test widens only the dial
	old := Dial
	Dial = func(path string) (net.Conn, error) { return net.DialTimeout("unix", path, 30*time.Second) }
	defer func() { Dial = old }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		line, _ := bufio.NewReader(c).ReadString('\n')
		var req map[string]any
		json.Unmarshal([]byte(line), &req)
		c.Write([]byte(fmt.Sprintf("{\"ok\": true, \"message\": \"got %v %v\"}\n", req["cmd"], req["reset"])))
	}()
	if rc := e.ctl("takeback", "--reset"); rc != 0 || e.out.String() != "got takeback true\n" {
		t.Errorf("rc %d %q %q", rc, e.out, e.err)
	}
}

func readFile(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGuardTimeout_RCLI36(t *testing.T) {
	if testing.Short() {
		t.Skip("takes the 2 s timeout")
	}
	e := newEnv(t, "gateway-ha-shared-wan.yml")
	(&fakeGuard{hang: true}).install(t)
	start := time.Now()
	rc := e.ctl("takeback")
	if rc != 1 || !strings.Contains(e.err.String(), "cannot reach the HA guard (") || !strings.Contains(e.err.String(), "): timed out; is dmz-ha-guard.service running?") {
		t.Errorf("rc %d %q", rc, e.err)
	}
	if d := time.Since(start); d < time.Second || d > 10*time.Second {
		t.Errorf("took %v", d)
	}
}

// TestReadiness_RHA27 checks the failover line in both directions: ready when nothing is wrong, and every reason named when things are.
func TestReadiness_RHA27(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.haRunner(ipJ)
	e.write("run/dmz/ha.state", "MASTER\n")
	if e.ctl("status"); !strings.Contains(e.out.String(), "failover     ready\n") {
		t.Errorf("want ready:\n%s", e.out)
	}
	// everything wrong at once
	e = newEnv(t, "gateway-ha-vpn.yml")
	e.haRunner(ipJ)
	e.run.On(`^systemctl is-active keepalived$`, apply.Result{Stdout: "inactive\n"})
	e.run.On(`^systemctl is-active kea-dhcp4$`, apply.Result{Stdout: "failed\n"})
	e.run.On(`^ping `, apply.Result{Code: 1})
	e.run.On(`^conntrackd `, apply.Result{Stdout: "cache internal:\ncurrent active connections: 5\nconnections created: 9 failed: 3\n"})
	e.write("run/dmz/ha.state", "BACKUP\n")
	e.write("run/dmz/ha.maint", "1\n")
	e.ctl("status")
	for _, s := range []string{"failover     NOT ready\n", "keepalived is inactive", "the peer is not reachable on ha0", "maintenance is on for this node", "kea-dhcp4 is failed", "conntrackd reports 3 failed cache operations"} {
		if !strings.Contains(e.out.String(), s) {
			t.Errorf("missing %q in\n%s", s, e.out)
		}
	}
	// conntrackd missing
	e = newEnv(t, "gateway-ha-vpn.yml")
	e.haRunner(ipJ)
	e.run.On(`^conntrackd `, apply.Result{Code: 127, Stderr: "no"})
	e.ctl("status")
	if !strings.Contains(e.out.String(), "conntrackd is not available: flows would not survive") {
		t.Errorf("%s", e.out)
	}
}

// TestParseConntrackd_RHA27 reads the two caches separately: the standby's number that matters is the external one.
func TestParseConntrackd_RHA27(t *testing.T) {
	out := "cache internal:\ncurrent active connections:\t 7\nconnections created: 9\tfailed: 1\n\ncache external:\ncurrent active connections:\t 40\nconnections created: 50\tfailed: 2\n"
	if got, want := parseConntrackd(out), (ctStats{Internal: 7, External: 40, Failed: 3}); got != want {
		t.Errorf("got %+v want %+v", got, want)
	}
	if got := parseConntrackd(""); got != (ctStats{}) {
		t.Errorf("empty: %+v", got)
	}
}

// TestHistory_RHA29 prints the recorded role changes with their cause, raw with --json, and says so when there are none.
func TestHistory_RHA29(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	if e.ctl("history"); e.out.String() != "no role change recorded since boot\n" {
		t.Errorf("%q", e.out)
	}
	line1 := `{"ts":1700000000,"src":"ha","ev":"role","from":"none","to":"BACKUP","cause":"vrrp"}`
	line2 := `{"ts":1700000100,"src":"ha","ev":"role","from":"BACKUP","to":"MASTER","cause":"maintenance"}`
	e.write("run/dmz/ha.history", line1+"\n"+line2+"\n")
	e.ctl("history")
	for _, s := range []string{"none    -> BACKUP   (vrrp)\n", "BACKUP  -> MASTER   (maintenance)\n"} {
		if !strings.Contains(e.out.String(), s) {
			t.Errorf("missing %q in\n%s", s, e.out)
		}
	}
	if e.ctl("history", "--json"); e.out.String() != line1+"\n"+line2+"\n" {
		t.Errorf("--json: %q", e.out)
	}
}

// TestStatus_RHA27_NotPaired: while the pair is not paired Kea HA and state sync are on the HA address, and the status says so (R-SW-43, Q-HA-28).
func TestStatus_RHA27_NotPaired(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.haRunner(ipJ)
	e.write("run/dmz/ha.state", "MASTER\n")
	if e.ctl("status"); !strings.Contains(e.out.String(), "pairing      not paired: Kea HA and state sync are on the HA address\n") {
		t.Errorf("no not-paired line:\n%s", e.out)
	}
}

// TestStatus_RHA51_SinceLines: with a role history and a steps line in the journal, `ha status` says since when the node has its state and how long the takeover took.
func TestStatus_RHA51_SinceLines(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.haRunner(ipJ)
	e.write("run/dmz/ha.state", "MASTER\n")
	e.write("run/dmz/ha.history", `{"ts":1700000000,"src":"ha","ev":"role","from":"none","to":"BACKUP","cause":"vrrp"}`+"\n"+
		`{"ts":1700003000,"src":"ha","ev":"role","from":"BACKUP","to":"MASTER","cause":"vrrp"}`+"\n")
	e.run.On(`^journalctl -t dmz-ha `, apply.Result{Stdout: "1700003002.4 h dmz-ha[2]: notify MASTER steps (ms after start, uptime 9.1): start=+0 wan=+800 done=+812\n"})
	if rc := e.ctl("status"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	out := e.out.String()
	for _, w := range []string{"since        ", "failover: BACKUP -> MASTER", "takeover     this node became MASTER at ", "its steps took 812 ms (VRRP MASTER to done)"} {
		if !strings.Contains(out, w) {
			t.Errorf("want %q in:\n%s", w, out)
		}
	}
}
