// SPDX-License-Identifier: GPL-2.0-only

package bootstrap

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/host"
)

// pairBox is a fresh box as the admin hands it to `bootstrap --for-pair`: what its commands answer, and what ran.
type pairBox struct {
	nics      int
	ntp, sshd bool
	sudoOK    bool
	ran       []string
}

func (p *pairBox) Run(_ context.Context, c apply.Cmd) apply.Result {
	s := c.String()
	p.ran = append(p.ran, s)
	switch {
	case s == "ip -j addr show":
		var l []string
		l = append(l, `{"ifname":"lo","link_type":"loopback"}`)
		for i := 0; i < p.nics; i++ {
			addr := ""
			if i == 0 {
				addr = `,"addr_info":[{"family":"inet","local":"192.0.2.50","scope":"global"}]`
			}
			l = append(l, `{"ifname":"ens1`+string(rune('8'+i))+`","link_type":"ether","operstate":"UP"`+addr+`}`)
		}
		l = append(l, `{"ifname":"ens18.10","link_type":"ether","link":"ens18"}`) // a VLAN: not a NIC to count
		return apply.Result{Stdout: "[" + strings.Join(l, ",") + "]"}
	case s == "timedatectl show -p NTP --value", s == "timedatectl show -p NTPSynchronized --value":
		return yesNo(p.ntp)
	case s == "timedatectl set-ntp true":
		p.ntp = true
		return apply.Result{}
	case s == "systemctl is-enabled sshd.service":
		return state(p.sshd, "enabled", "disabled")
	case s == "systemctl is-active sshd.service":
		return state(p.sshd, "active", "inactive")
	case s == "systemctl enable --now sshd.service":
		p.sshd = true
		return apply.Result{}
	case s == "id -u admin":
		return apply.Result{Stdout: "1000\n"}
	case s == "sudo -l -U admin":
		if p.sudoOK {
			return apply.Result{Stdout: "User admin may run the following commands:\n    (ALL) ALL\n"}
		}
		return apply.Result{Stdout: "User admin is not allowed to run sudo on box.\n"}
	}
	return apply.Result{Code: 1, Stderr: "unexpected in this test: " + s}
}

func yesNo(on bool) apply.Result {
	if on {
		return apply.Result{Stdout: "yes\n"}
	}
	return apply.Result{Stdout: "no\n"}
}

func (n *node) pairCtl(box *pairBox, args ...string) int {
	n.out.Reset()
	n.err.Reset()
	c := &cli.Ctx{Prog: "dmzctl", Stdout: &n.out, Stderr: &n.err, Stdin: strings.NewReader(""), Env: func(k string) string {
		switch k {
		case "DMZ_ROOT":
			return n.root
		case host.InlineEnv:
			return "1"
		case "SUDO_USER":
			return "admin"
		}
		return ""
	}, Runner: box, Now: func() time.Time { return n.now }, Ctx: context.Background()}
	return cli.Execute(c, root(), append([]string{"bootstrap", "--for-pair"}, args...))
}

func freshPairBox(t *testing.T) *node {
	n := newNode(t)
	n.put("usr/bin/pacman", "", 0o755)
	line, _ := hostKey(t)
	n.put("etc/ssh/ssh_host_ed25519_key.pub", line, 0o644)
	return n
}

func mutating(ran []string) []string {
	var out []string
	for _, s := range ran {
		if s == "timedatectl set-ntp true" || s == "systemctl enable --now sshd.service" || strings.HasPrefix(s, "ssh-keygen") {
			out = append(out, s)
		}
	}
	return out
}

// R-CLI-115 (Q-CLI-26). TestBootstrap_RCLI115_ForPairLeavesTheBoxAsHaAddWantsIt: a fresh box is prepared (NTP on, sshd on), nothing of dmzd is
// configured on it, the summary gives the ha add line with its address and the admin's login, and a second run changes nothing.
func TestBootstrap_RCLI115_ForPairLeavesTheBoxAsHaAddWantsIt(t *testing.T) {
	n := freshPairBox(t)
	box := &pairBox{nics: 3, sudoOK: true}
	if rc := n.pairCtl(box, "--yes"); rc != 0 {
		t.Fatalf("rc %d\n%s%s", rc, n.out.String(), n.err.String())
	}
	if got := mutating(box.ran); strings.Join(got, "|") != "timedatectl set-ntp true|systemctl enable --now sshd.service" {
		t.Errorf("ran %v", got)
	}
	for _, f := range []string{"etc/dmz/node.yml", "etc/dmz/dmzd.yml", "etc/dmz/gateway.yml"} {
		if n.exists(f) {
			t.Errorf("%s was written: ha add wants no configuration on the second box", f)
		}
	}
	out := n.out.String()
	for _, want := range []string{"sudo dmzctl ha add admin@192.0.2.50", "ssh host key", "ready to become the second node"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary lacks %q:\n%s", want, out)
		}
	}
	box.ran = nil
	if rc := n.pairCtl(box, "--yes"); rc != 0 || len(mutating(box.ran)) != 0 || !strings.Contains(n.out.String(), "nothing to do") {
		t.Errorf("second run: rc %d, ran %v\n%s", rc, mutating(box.ran), n.out.String())
	}
}

// TestBootstrap_RCLI115_ForPairRefusesWhatHaAddRefuses: each thing ha add would stop on is refused here first, with nothing changed.
func TestBootstrap_RCLI115_ForPairRefusesWhatHaAddRefuses(t *testing.T) {
	for _, tc := range []struct {
		name string
		prep func(n *node, b *pairBox)
		want string
	}{
		{"two NICs", func(n *node, b *pairBox) { b.nics = 2 }, "2 Ethernet NIC(s)"},
		{"no pacman", func(n *node, b *pairBox) { _ = removeAll(n, "usr/bin/pacman") }, "no pacman"},
		{"no sudo", func(n *node, b *pairBox) { b.sudoOK = false }, "may not use sudo"},
		{"pair state", func(n *node, b *pairBox) { n.put("var/lib/dmz/ha/peer.json", "{}", 0o600) }, "holds pair state"},
		{"ha secret", func(n *node, b *pairBox) { n.put("etc/dmz/ha/vrrp.secret", "x", 0o600) }, "holds pair state"},
		{"a draft", func(n *node, b *pairBox) { n.put("etc/dmz/node.yml", "hostname: a\n", 0o644) }, "--force moves them"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := freshPairBox(t)
			box := &pairBox{nics: 3, sudoOK: true}
			tc.prep(n, box)
			if rc := n.pairCtl(box, "--yes"); rc != 1 {
				t.Fatalf("rc %d, want 1\n%s", rc, n.out.String())
			}
			if !strings.Contains(n.out.String(), tc.want) {
				t.Errorf("output lacks %q:\n%s", tc.want, n.out.String())
			}
			if strings.Contains(n.out.String(), "dmzctl ha add admin@") {
				t.Errorf("a refused box is offered to ha add:\n%s", n.out.String())
			}
			if m := mutating(box.ran); len(m) != 0 {
				t.Errorf("changed %v on a refused run", m)
			}
		})
	}
}

// TestBootstrap_RCLI115_ForceMovesALeftConfigurationAside: --force copies node.yml and dmzd.yml to the backup directory and removes them; pair state
// is refused even with --force.
func TestBootstrap_RCLI115_ForceMovesALeftConfigurationAside(t *testing.T) {
	n := freshPairBox(t)
	n.put("etc/dmz/node.yml", "hostname: draft\n", 0o644)
	n.put("etc/dmz/dmzd.yml", "schema_version: 2\n", 0o644)
	box := &pairBox{nics: 3, sudoOK: true, ntp: true, sshd: true}
	if rc := n.pairCtl(box, "--yes", "--force"); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, n.out.String())
	}
	if n.exists("etc/dmz/node.yml") || n.exists("etc/dmz/dmzd.yml") {
		t.Error("the old configuration is still in /etc/dmz")
	}
	for _, name := range []string{"dmz-node.yml.", "dmz-dmzd.yml."} {
		if !strings.Contains(n.out.String(), backupDir+"/"+name) {
			t.Errorf("no backup %s named:\n%s", name, n.out.String())
		}
	}
	m := freshPairBox(t)
	m.put("var/lib/dmz/ha/pair.key", "k", 0o600)
	if rc := m.pairCtl(box, "--yes", "--force"); rc != 1 || !m.exists("var/lib/dmz/ha/pair.key") {
		t.Errorf("--force touched pair state: rc %d", rc)
	}
}

func removeAll(n *node, rel string) error {
	return os.Remove(n.root + "/" + rel)
}
