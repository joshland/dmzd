// SPDX-License-Identifier: GPL-2.0-only

package bootstrap

import (
	"context"
	"math/rand"
	"os"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	hactl "git.ashbyte.com/Firewallers/dmzd/internal/ctl/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
)

const llSync = "0123456789abcdef0123456789abcdef"

type llFake struct {
	hello []byte
	q     [][]byte
}

func (f *llFake) Send(string, []byte) error { f.q = append(f.q, f.hello); return nil }
func (f *llFake) Recv(time.Duration) ([]byte, string, error) {
	if len(f.q) == 0 {
		time.Sleep(time.Millisecond)
		return nil, "", ll.ErrTimeout
	}
	b := f.q[0]
	f.q = f.q[1:]
	return b, "fe80::2", nil
}
func (f *llFake) Close() error { return nil }

// guardRun answers the guard unit as active until it is stopped, and logs the calls.
type guardRun struct {
	*fakeRun
	active bool
}

func (g *guardRun) Run(ctx context.Context, c apply.Cmd) apply.Result {
	switch c.String() {
	case "systemctl is-active --quiet dmz-ha-guard.service":
		g.log = append(g.log, c.String())
		if g.active {
			return apply.Result{}
		}
		return apply.Result{Code: 3}
	case "systemctl stop dmz-ha-guard.service":
		g.active = false
	case "systemctl start dmz-ha-guard.service":
		g.active = true
	}
	return g.fakeRun.Run(ctx, c)
}

func linkLocalPrimary(t *testing.T) (*node, *guardRun) {
	n := newNode(t)
	cfg := strings.Replace(example(t, "gateway-ha-shared-wan"), "  vrid: 10\n", "  vrid: 10\n  link: {mode: linklocal}\n", 1)
	n.put("etc/dmz/gateway.yml", "schema_version: 2\n"+cfg, 0o640)
	line, _ := hostKey(t)
	n.put("etc/ssh/ssh_host_ed25519_key.pub", line, 0o644)
	n.put("etc/dmz/ha-sync.key", llSync+"\n", 0o600)
	g := &guardRun{fakeRun: n.run, active: true}
	n.run = g.fakeRun
	return n, g
}

func TestBootstrap_QHA10_RunsHaPairAroundTheGuardAndSecondRunSaysOk(t *testing.T) {
	n, g := linkLocalPrimary(t)
	_, peerPub, _ := pairing.NewKey(rand.New(rand.NewSource(42)))
	hello := ll.NewPath(ll.Config{Key: []byte(llSync), Node: "fw-b", Pair: "10", Iface: "ha0", Boot: 5, Pub: peerPub, Now: time.Now}).Hello()
	oldOpen, oldRand := hactl.OpenLL, hactl.PairRand
	t.Cleanup(func() { hactl.OpenLL, hactl.PairRand = oldOpen, oldRand })
	hactl.OpenLL = func(string) (ll.Transport, error) { return &llFake{hello: hello}, nil }
	hactl.PairRand = rand.New(rand.NewSource(7))
	c := n.ctx("y\n")
	c.Runner = g
	if rc := runWith(c, "--yes"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, n.out.String(), n.err.String())
	}
	out := n.out.String()
	if !strings.Contains(out, "pinned.") || !strings.Contains(out, "changed       linkpair") {
		t.Fatalf("no pairing:\n%s", out)
	}
	if pairing.LoadPin(n.root+"/var/lib/dmz/ha/peer.json") == nil {
		t.Fatal("no pin stored")
	}
	log := strings.Join(g.log, "\n")
	if i, j := strings.Index(log, "systemctl stop dmz-ha-guard.service"), strings.Index(log, "systemctl start dmz-ha-guard.service"); i < 0 || j < i {
		t.Errorf("the guard is stopped then started again:\n%s", log)
	}
	if !g.active {
		t.Error("the guard must be running again")
	}
	n.run.pending = false
	n.out.Reset()
	c = n.ctx("")
	c.Runner = g
	if rc := runWith(c, "--yes"); rc != 0 || !strings.Contains(n.out.String(), "nothing to do") {
		t.Fatalf("second run rc %d\n%s", rc, n.out.String())
	}
}

func TestBootstrap_QHA10_DeclinedCodeRefusesAndStillRestartsTheGuard(t *testing.T) {
	n, g := linkLocalPrimary(t)
	_, peerPub, _ := pairing.NewKey(rand.New(rand.NewSource(42)))
	hello := ll.NewPath(ll.Config{Key: []byte(llSync), Node: "fw-b", Pair: "10", Iface: "ha0", Boot: 5, Pub: peerPub, Now: time.Now}).Hello()
	oldOpen, oldRand := hactl.OpenLL, hactl.PairRand
	t.Cleanup(func() { hactl.OpenLL, hactl.PairRand = oldOpen, oldRand })
	hactl.OpenLL = func(string) (ll.Transport, error) { return &llFake{hello: hello}, nil }
	hactl.PairRand = rand.New(rand.NewSource(7))
	c := n.ctx("n\n")
	c.Runner = g
	if rc := runWith(c, "--yes"); rc == 0 {
		t.Fatalf("a declined code must not succeed\n%s", n.out.String())
	}
	if _, err := os.Stat(n.root + "/var/lib/dmz/ha/peer.json"); err == nil {
		t.Error("a pin was stored")
	}
	if !g.active {
		t.Error("the guard must run again after a refused pairing")
	}
}

func runWith(c *cli.Ctx, args ...string) int {
	return cli.Execute(c, root(), append([]string{"bootstrap"}, args...))
}
