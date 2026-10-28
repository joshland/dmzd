// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/enrol"
)

// Ports of tests/test_ctl_vpn.py Commands (R-CLI-28, R-CLI-32).

func TestStatus_RCLI28_CannedWgOutput(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	keys := e.peerKeys()
	now := testNow.Unix()
	dump := fmt.Sprintf("PRIV\tSERVER\t51820\toff\n%s\t(none)\t198.51.100.7:40000\t10.99.0.2/32\t%d\t2048\t4096\t25\n", keys["josh-laptop"], now-90)
	e.r.On(`^ip netns exec remote wg show wgr0 dump$`, okRes(dump))
	e.r.On(`^ip netns exec s2s`, apply.Result{Code: 1, Stderr: "no such"})
	out := e.ok("vpn", "status")
	has(t, out, "198.51.100.7:40000", "1m30s ago", "2.0K", "bob-phone [INTERNET]", "never", "(not running)")
	rx(t, out, `(?m)^NS\s+TUNNEL\s+PEER\s+ENDPOINT\s+HANDSHAKE\s+RX\s+TX\s+ADDRESS$`)
	out = e.ok("vpn", "status", "--ns", "remote")
	if strings.Contains(out, "branch1") {
		t.Errorf("--ns remote shows branch1:\n%s", out)
	}
}

func TestStatus_RCLI28_NoPeersYet(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	b, _ := os.ReadFile(e.cfg)
	s := string(b)
	i := strings.Index(s, "    peers:")
	if i < 0 {
		t.Skip("no peers block")
	}
	// drop every peer of wgr0 and its egress_ip with the doc API instead of text surgery
	doc := e.doc()
	tun := findTunnel(doc, "wgr0")
	tun.t.Set("peers", []any{})
	if pol := gmap(gget(tun.t, "policy")); pol != nil {
		delKey(pol, "egress_ip")
	}
	text, _ := cliDump(doc)
	os.WriteFile(e.cfg, []byte(text), 0o644)
	e.r.On(`wg show wgr0 dump`, okRes("PRIV\tSERVER\t51820\toff\n"))
	out := e.ok("vpn", "status", "--ns", "remote")
	has(t, out, "(no peers yet)", "wgr0", "10.99.0.1/24")
}

func TestNsList_RCLI28(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.r.On(`^ip netns list$`, okRes("remote (id: 0)\n"))
	out := e.ok("vpn", "ns", "list")
	rx(t, out, `remote\s+shared\s+vh-remote\s+10\.99\.255\.0/30\s+wgr0\s+up`)
	rx(t, out, `s2s\s+shared\s+vh-s2s\s+10\.98\.255\.0/30\s+branch1\s+down`)
}

func TestNsExecShell_RCLI28(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	var calls [][]string
	old := execProcess
	execProcess = func(a []string) error { calls = append(calls, a); return nil }
	defer func() { execProcess = old }()
	e.ok("vpn", "ns", "exec", "remote", "--", "ip", "addr")
	e.ok("vpn", "ns", "shell", "remote")
	if got := strings.Join(calls[0], " "); got != "ip netns exec remote ip addr" {
		t.Errorf("exec: %s", got)
	}
	if got := strings.Join(calls[1], " "); got != "ip netns exec remote /bin/sh" {
		t.Errorf("shell: %s", got)
	}
	e.bad("unknown namespace 'ghost' (have: remote, s2s)", "vpn", "ns", "exec", "ghost", "--", "ip")
	e.bad("no command given (dmzctl vpn ns exec NS -- CMD ...)", "vpn", "ns", "exec", "remote", "--")
	if len(calls) != 2 {
		t.Errorf("exec ran on errors: %v", calls)
	}
}

func TestPingTrace_RCLI28(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.r.On(`ping`, apply.Result{Stdout: "PING ok\n", Code: 1})
	rc, out, _ := e.run("vpn", "ping", "remote", "10.10.0.1", "-c", "2")
	if rc != 1 || out != "PING ok\n" {
		t.Errorf("ping rc=%d out=%q", rc, out)
	}
	if len(e.r.Ran("ip netns exec remote ping -c 2 -- 10.10.0.1")) == 0 {
		t.Errorf("log: %v", e.r.Log)
	}
	e.r.On(`^which traceroute`, apply.Result{Code: 1})
	e.r.On(`^which tracepath`, apply.Result{Stdout: "/usr/bin/tracepath\n"})
	e.ok("vpn", "trace", "remote", "10.10.0.1")
	if len(e.r.Ran("ip netns exec remote tracepath -n -- 10.10.0.1")) == 0 {
		t.Errorf("log: %v", e.r.Log)
	}
	e.r.On(`^which`, apply.Result{Code: 1})
	e.bad("neither traceroute nor tracepath is installed", "vpn", "trace", "remote", "10.10.0.1")
	e.bad("unknown namespace", "vpn", "ping", "ghost", "1.1.1.1")
}

func TestInit_RCLI32(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.ok("vpn", "init", "guests", "--no-apply")
	g := gmap(gget(gmap(gget(e.doc(), "vpn")), "guests"))
	if gstr(g, "transit") != "10.99.255.252/30" || len(glist(gget(g, "tunnels"))) != 0 {
		t.Errorf("guests: %v", g)
	}
	e.valid()
	e.bad("namespace 'guests' already exists", "vpn", "init", "guests", "--no-apply")
	rc, _, err := e.run("vpn", "init", "LAN", "--no-apply")
	if rc != 1 || !strings.Contains(err, "invalid namespace name") {
		t.Errorf("rc=%d %s", rc, err)
	}
}

func TestInit_RCLI32_WithTunnel(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.ok("vpn", "init", "guests", "--tunnel", "wgg0", "--endpoint", "vpn.example.net:51830", "--no-apply")
	tun := e.tunnelRaw("wgg0")
	if gstr(tun, "listen_port") != "51822" || gstr(tun, "address") != "10.99.1.1/24" || gstr(tun, "endpoint") != "vpn.example.net:51830" {
		t.Errorf("tunnel: %v", tun)
	}
	e.valid()
	e.bad("tunnel 'wgr0' already exists", "vpn", "init", "other", "--tunnel", "wgr0", "--no-apply")
	e.bad("--address: 'x' is not a CIDR", "vpn", "init", "other", "--tunnel", "wq", "--address", "x", "--no-apply")
}

func TestClientListShow_RCLI32(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	out := e.ok("vpn", "client", "list")
	rx(t, out, `josh-laptop\s+wgr0\s+10\.99\.0\.2`)
	rx(t, out, `bob-phone\s+wgr0\s+10\.99\.0\.3\s+\S+\s+\[INTERNET\]\s+own`)
	if strings.Contains(out, "branch1") {
		t.Errorf("site listed as client:\n%s", out)
	}
	out = e.ok("vpn", "client", "show", "bob-phone")
	has(t, out, "INTERNET: yes", "0.0.0.0/0", "policy:      peer-specific", "client routes: 10.99.0.0/24")
	e.bad("no client named 'branch1' (see `dmzctl vpn client list`)", "vpn", "client", "show", "branch1")
}

func TestClientRmRotate_RVPN28(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	nk := genkey(t)
	out := e.ok("vpn", "client", "rotate", "josh-laptop", "--pubkey", nk, "--no-apply")
	fpn, _ := enrol.Fingerprint(nk)
	has(t, out, "replaced the key of 'josh-laptop' (new fingerprint "+fpn+")")
	if e.peerKeys()["josh-laptop"] != nk {
		t.Error("key not replaced")
	}
	e.valid()
	e.bad("--pubkey: not a WireGuard key (44-character base64)", "vpn", "client", "rotate", "josh-laptop", "--pubkey", "bad", "--no-apply")
	e.bad("no client named 'ghost'", "vpn", "client", "rotate", "ghost", "--pubkey", nk, "--no-apply")
	e.bad("no client named 'branch1'", "vpn", "client", "rotate", "branch1", "--pubkey", nk, "--no-apply")
	e.ok("vpn", "client", "rm", "josh-laptop", "--no-apply")
	if got := peerNames(e.tunnelRaw("wgr0")); strings.Join(got, ",") != "bob-phone" {
		t.Errorf("peers: %v", got)
	}
	e.valid()
	e.bad("no client named 'branch1'", "vpn", "client", "rm", "branch1", "--no-apply")
	if _, err := os.Stat(e.cfg + ".bak"); err != nil {
		t.Errorf("no backup: %v", err)
	}
}

func TestEditApplies_RCLI6(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	rc, out, _ := e.run("vpn", "client", "rm", "josh-laptop", "--dry-run")
	if rc != 0 || !strings.HasPrefix(out, "--- current\n+++ proposed\n") {
		t.Errorf("dry-run: %d %q", rc, out)
	}
	if got := peerNames(e.tunnelRaw("wgr0")); len(got) != 2 {
		t.Errorf("dry-run wrote: %v", got)
	}
	out = e.ok("vpn", "client", "rm", "josh-laptop", "--no-apply")
	has(t, out, "removed client 'josh-laptop'", "not applied (--no-apply)")
	_ = filepath.Join
}
