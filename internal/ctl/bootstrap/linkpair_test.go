// SPDX-License-Identifier: GPL-2.0-only

package bootstrap

import (
	"context"
	"encoding/json"
	"math/rand"
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	hactl "git.ashbyte.com/Firewallers/dmzd/internal/ctl/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll/llsim"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
)

const llSync = "0123456789abcdef0123456789abcdef"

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
	cfg := strings.Replace(example(t, "gateway-ha-shared-wan"), "  vrid: 10\n", "  vrid: 10\n", 1)
	n.put("etc/dmz/gateway.yml", "schema_version: 2\n"+cfg, 0o640)
	line, _ := hostKey(t)
	n.put("etc/ssh/ssh_host_ed25519_key.pub", line, 0o644)
	n.put("etc/dmz/ha/sync.key", llSync+"\n", 0o600)
	g := &guardRun{fakeRun: n.run, active: true}
	n.run = g.fakeRun
	return n, g
}

func TestBootstrap_QHA10_RunsHaPairAroundTheGuardAndSecondRunSaysOk(t *testing.T) {
	n, g := linkLocalPrimary(t)
	_, peerPub, _ := pairing.NewKey(rand.New(rand.NewSource(42)))
	peerNonce, _ := pairing.NewNonce(rand.New(rand.NewSource(43)))
	oldOpen, oldRand := hactl.OpenLL, hactl.PairRand
	t.Cleanup(func() { hactl.OpenLL, hactl.PairRand = oldOpen, oldRand })
	hactl.OpenLL = func(string) (ll.Transport, error) {
		return llsim.New(ll.Config{Key: []byte(llSync), Node: "fw-b", Pair: "10", Iface: "ha0", Boot: 5, Pub: peerPub, Nonce: peerNonce}), nil
	}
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
	n.put("var/lib/dmz/takeover-status.json", `{"state":"confirmed"}`, 0o644) // what `host confirm` records (R-CLI-54)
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
	peerNonce, _ := pairing.NewNonce(rand.New(rand.NewSource(43)))
	oldOpen, oldRand := hactl.OpenLL, hactl.PairRand
	t.Cleanup(func() { hactl.OpenLL, hactl.PairRand = oldOpen, oldRand })
	hactl.OpenLL = func(string) (ll.Transport, error) {
		return llsim.New(ll.Config{Key: []byte(llSync), Node: "fw-b", Pair: "10", Iface: "ha0", Boot: 5, Pub: peerPub, Nonce: peerNonce}), nil
	}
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

// autoPair lets a node's bootstrap run its linkpair step against a simulated peer (every schema 2 pair names a sync key, Q-HA-27, so the step runs for
// the VIP examples too). The simulated peer signs with whatever key the node has at that moment (bootstrap makes it in the secrets step).
func autoPair(t *testing.T, n *node) {
	t.Helper()
	_, peerPub, _ := pairing.NewKey(rand.New(rand.NewSource(42)))
	peerNonce, _ := pairing.NewNonce(rand.New(rand.NewSource(43)))
	oldOpen, oldRand := hactl.OpenLL, hactl.PairRand
	t.Cleanup(func() { hactl.OpenLL, hactl.PairRand = oldOpen, oldRand })
	hactl.OpenLL = func(string) (ll.Transport, error) {
		key, err := os.ReadFile(n.root + "/etc/dmz/ha/sync.key")
		if err != nil {
			key = []byte(llSync)
		}
		return llsim.New(ll.Config{Key: []byte(strings.TrimSpace(string(key))), Node: "fw-b", Pair: "10", Iface: "ha0", Boot: 5, Pub: peerPub, Nonce: peerNonce}), nil
	}
	hactl.PairRand = rand.New(rand.NewSource(7))
}

// noLink answers `ip link show dev <name>` as a missing device.
type noLink struct{ *guardRun }

func (r noLink) Run(ctx context.Context, c apply.Cmd) apply.Result {
	if strings.HasPrefix(c.String(), "ip link show dev ") {
		return apply.Result{Code: 1, Stderr: "Device \"ha0\" does not exist."}
	}
	return r.guardRun.Run(ctx, c)
}

// R-CLI-54, report-51: when the HA interface does not exist (the NICs still have their kernel names) the linkpair step says so and does not run
// `dmzctl ha pair`, which would wait for a link-local address and blame DAD.
func TestBootstrap_RCLI54_LinkpairNamesAMissingHALink(t *testing.T) {
	n, g := linkLocalPrimary(t)
	opened := false
	oldOpen := hactl.OpenLL
	t.Cleanup(func() { hactl.OpenLL = oldOpen })
	hactl.OpenLL = func(string) (ll.Transport, error) { opened = true; return nil, os.ErrNotExist }
	n.put("var/lib/dmz/takeover-status.json", `{"state":"confirmed"}`, 0o644)
	n.run.managed = true
	c := n.ctx("")
	c.Runner = noLink{g}
	if rc := runWith(c, "--yes"); rc == 0 {
		t.Fatalf("bootstrap must stop at linkpair\n%s", n.out.String())
	}
	out := n.out.String()
	if !strings.Contains(out, "the HA link ha0 does not exist on this box") || !strings.Contains(out, "--rename-links") {
		t.Errorf("the linkpair row does not name the missing link:\n%s", out)
	}
	if opened {
		t.Error("dmzctl ha pair ran without the HA link")
	}
}

// report-114 (Q-CLI-13 pairing): the primary cannot finish linkpair until the secondary has joined, and the secondary cannot join without the token. A
// refusal after the pairing step must therefore still print the token (and the join command), and it must be the token that pairing.json holds.
func TestBootstrap_Report114_TokenIsPrintedWhenLinkpairRefuses(t *testing.T) {
	n, g := linkLocalPrimary(t)
	n.put("var/lib/dmz/takeover-status.json", `{"state":"confirmed"}`, 0o644)
	n.run.managed = true
	c := n.ctx("")
	c.Runner = noLink{g}
	if rc := runWith(c, "--yes"); rc == 0 {
		t.Fatalf("bootstrap must stop at linkpair\n%s", n.out.String())
	}
	raw, err := os.ReadFile(n.root + "/var/lib/dmz/bootstrap/pairing.json")
	if err != nil {
		t.Fatal(err)
	}
	var p Pairing
	if err := json.Unmarshal(raw, &p); err != nil || p.Token == "" {
		t.Fatalf("no token issued: %v", err)
	}
	if _, err := ParseToken(p.Token, c.Now()); err != nil {
		t.Fatalf("the stored token does not parse: %v", err)
	}
	if out := n.out.String(); !strings.Contains(out, "dmzctl bootstrap --join "+p.Token) {
		t.Errorf("the refused run does not print the token or the join command:\n%s", out)
	}
}

// report-114 (field, 2026-12-08): the primary shows a valid token or says why there is none and the command that makes one; a refusal in the plan
// phase shows a token that was issued earlier.
func TestBootstrap_Report114_NoTokenSaysWhyAndHow(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(p *Pairing)
		want   string
	}{
		{"used", func(p *Pairing) { p.Used = 1700000000 }, "the last one was used at"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, g := linkLocalPrimary(t)
			n.put("var/lib/dmz/takeover-status.json", `{"state":"confirmed"}`, 0o644)
			n.run.managed = true
			c := n.ctx("")
			c.Runner = noLink{g}
			runWith(c, "--yes") // issues the token
			path := n.root + "/var/lib/dmz/bootstrap/pairing.json"
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var p Pairing
			if err := json.Unmarshal(raw, &p); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&p)
			raw, _ = json.Marshal(p)
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			n.out.Reset()
			c = n.ctx("")
			c.Runner = noLink{g}
			runWith(c, "--yes")
			out := n.out.String()
			if !strings.Contains(out, tc.want) || !strings.Contains(out, "dmzctl bootstrap --new-token") {
				t.Errorf("want %q and the --new-token command:\n%s", tc.want, out)
			}
		})
	}
}

func TestBootstrap_Report114_PlanRefusalStillShowsTheIssuedToken(t *testing.T) {
	n, g := linkLocalPrimary(t)
	n.put("var/lib/dmz/takeover-status.json", `{"state":"confirmed"}`, 0o644)
	n.run.managed = true
	c := n.ctx("")
	c.Runner = noLink{g}
	runWith(c, "--yes") // issues the token
	raw, _ := os.ReadFile(n.root + "/var/lib/dmz/bootstrap/pairing.json")
	var p Pairing
	if err := json.Unmarshal(raw, &p); err != nil || p.Token == "" {
		t.Fatalf("no token: %v", err)
	}
	if err := os.Remove(n.root + "/etc/ssh/ssh_host_ed25519_key.pub"); err != nil { // the pairing step refuses in the plan
		t.Fatal(err)
	}
	n.out.Reset()
	c = n.ctx("")
	c.Runner = noLink{g}
	if rc := runWith(c, "--new-token"); rc == 0 {
		t.Fatalf("the plan must refuse\n%s", n.out.String())
	}
	if out := n.out.String(); !strings.Contains(out, "nothing was changed") || !strings.Contains(out, "dmzctl bootstrap --join "+p.Token) {
		t.Errorf("a plan-phase refusal hides the token:\n%s", out)
	}
}
