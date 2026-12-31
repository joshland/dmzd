// SPDX-License-Identifier: GPL-2.0-only

package links

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
)

func run(t *testing.T, root string, fr *apply.FakeRunner, argv ...string) (int, string, string) {
	t.Helper()
	if fr == nil {
		fr = &apply.FakeRunner{}
	}
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Runner: fr,
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return ""
		},
		Now: time.Now, Ctx: context.Background()}
	rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"links"}, argv...))
	return rc, out.String(), errb.String()
}

// box is a fake root with the NICs given (each with a device directory, as a physical NIC has).
func box(t *testing.T, nics ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, n := range nics {
		if err := os.MkdirAll(filepath.Join(root, "sys/class/net", n, "device"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func logHas(fr *apply.FakeRunner, re string) bool {
	r := regexp.MustCompile(re)
	for _, l := range fr.Log {
		if r.MatchString(l) {
			return true
		}
	}
	return false
}

// TestLinks_RCLI120_AddVLANDeclaresTheTrunkByName: the NIC is declared by the name the box gives it (no MAC typed or written), the VLAN on it, and from the
// installer (--root) the networkd files are written, a foreign networkd file moved aside, and networkd enabled in the target, nothing started.
func TestLinks_RCLI120_AddVLANDeclaresTheTrunkByName(t *testing.T) {
	root := box(t, "ens16")
	nd := filepath.Join(root, "etc/systemd/network")
	_ = os.MkdirAll(nd, 0o755)
	_ = os.WriteFile(filepath.Join(nd, "50-trunk.network"), []byte("[Match]\nName=ens16\n"), 0o644)
	fr := &apply.FakeRunner{}
	rc, out, e := run(t, root, fr, "add", "vlan", "lan0", "--on", "ens16", "--id", "200", "--root", root)
	if rc != 0 {
		t.Fatalf("rc %d: %s %s", rc, out, e)
	}
	node := read(t, filepath.Join(root, "etc/dmz/node.yml"))
	for _, want := range []string{"name: ens16\n  kind: ethernet\n  match:\n    name: ens16", "name: lan0\n  kind: vlan\n  parent: ens16\n  id: 200"} {
		if !strings.Contains(node, want) {
			t.Errorf("node.yml lacks %q:\n%s", want, node)
		}
	}
	if strings.Contains(node, "mac") {
		t.Errorf("node.yml names a MAC:\n%s", node)
	}
	if got := read(t, filepath.Join(nd, "05-dmz-link-lan0.netdev")); !strings.Contains(got, "Kind=vlan") || !strings.Contains(got, "Id=200") {
		t.Errorf("netdev:\n%s", got)
	}
	if got := read(t, filepath.Join(nd, "10-dmz-link-ens16.network")); !strings.Contains(got, "VLAN=lan0") {
		t.Errorf("trunk network:\n%s", got)
	}
	if _, err := os.Stat(filepath.Join(nd, "50-trunk.network")); err == nil {
		t.Error("the foreign networkd file is still there")
	}
	if _, err := os.Stat(filepath.Join(root, "var/lib/dmz/links-aside/systemd-network/50-trunk.network")); err != nil {
		t.Errorf("the foreign file was not kept aside: %v", err)
	}
	if !logHas(fr, `^systemctl --root=\S+ enable systemd-networkd\.service$`) {
		t.Errorf("networkd not enabled in the target: %v", fr.Log)
	}
	if logHas(fr, `(start|restart|stop|networkctl)`) {
		t.Errorf("something ran on the installer's own system: %v", fr.Log)
	}
	// a second run changes nothing
	if rc, out, _ := run(t, root, fr, "apply", "--root", root); rc != 0 || !strings.Contains(out, "networkd files: no change") {
		t.Errorf("second apply: %d %s", rc, out)
	}
}

// TestLinks_RCLI120_Refusals: what is neither a link nor a NIC, a VLAN id twice on one parent, a name taken, and a link something still names.
func TestLinks_RCLI120_Refusals(t *testing.T) {
	root := box(t, "ens16", "enp1s0", "enp2s0")
	if rc, _, e := run(t, root, nil, "add", "vlan", "x", "--on", "nope", "--id", "5", "--root", root); rc == 0 || !strings.Contains(e, "neither a link of node.yml nor a NIC") {
		t.Errorf("unknown parent: %d %s", rc, e)
	}
	if rc, _, e := run(t, root, nil, "add", "vlan", "x", "--on", "ens16", "--id", "5000", "--root", root); rc == 0 || !strings.Contains(e, "1 to 4094") {
		t.Errorf("bad id: %d %s", rc, e)
	}
	if rc, _, e := run(t, root, nil, "add", "vlan", "lan0", "--on", "ens16", "--id", "200", "--root", root); rc != 0 {
		t.Fatalf("%d %s", rc, e)
	}
	if rc, _, e := run(t, root, nil, "add", "vlan", "v2", "--on", "ens16", "--id", "200", "--root", root); rc == 0 || !strings.Contains(e, "VLAN 200 on ens16 is lan0 already") {
		t.Errorf("same id: %d %s", rc, e)
	}
	if rc, _, e := run(t, root, nil, "add", "bond", "lan0", "--nics", "enp1s0", "--root", root); rc == 0 || !strings.Contains(e, `has a link "lan0" already`) {
		t.Errorf("name taken: %d %s", rc, e)
	}
	if rc, _, e := run(t, root, nil, "rm", "ens16", "--root", root); rc == 0 || !strings.Contains(e, "still named by the VLAN lan0") {
		t.Errorf("rm in use: %d %s", rc, e)
	}
	if rc, _, e := run(t, root, nil, "rm", "lan0", "--root", root); rc != 0 {
		t.Errorf("rm: %d %s", rc, e)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/systemd/network/05-dmz-link-lan0.netdev")); err == nil {
		t.Error("the removed link's netdev is still there")
	}
	if rc, _, e := run(t, root, nil, "add", "bond", "bond0", "--nics", "enp1s0,enp2s0", "--root", root); rc != 0 {
		t.Fatalf("bond: %d %s", rc, e)
	}
	if node := read(t, filepath.Join(root, "etc/dmz/node.yml")); !strings.Contains(node, "mode: 802.3ad") || !strings.Contains(node, "name: enp2s0") {
		t.Errorf("bond:\n%s", node)
	}
}

// TestLinks_RCLI121_LinkFilesAreTheFullRendersFiles: for every example that declares links, the links-only render writes exactly the files, byte for byte,
// that the full render writes for the same links (the .netdev and .link files: the .network of a carried link differs by design, it holds the role).
func TestLinks_RCLI121_LinkFilesAreTheFullRendersFiles(t *testing.T) {
	ex, _ := filepath.Glob("../../../reference/examples/*.yml")
	n := 0
	for _, f := range ex {
		b, _ := os.ReadFile(f)
		doc, err := config.Parse(b)
		if err != nil || !strings.Contains(string(b), "\nlinks:") {
			continue
		}
		m, err := model.Resolve(doc)
		if err != nil {
			continue
		}
		full := map[string]string{}
		for _, p := range render.Render(m).Files {
			full[filepath.Base(p.Path)] = p.Content
		}
		node := config.NewMap()
		v, _ := doc.(*config.Map).Get("links")
		node.Set("links", v)
		for name, text := range render.LinkFiles(model.ResolveLinksOnly(node)) {
			if strings.Contains(text, "Forward") {
				t.Errorf("%s %s turns forwarding on", filepath.Base(f), name)
			}
			if !strings.HasSuffix(name, ".netdev") && !strings.HasSuffix(name, ".link") {
				continue
			}
			n++
			if full[name] != text {
				t.Errorf("%s: %s differs from the full render:\n%s\n---\n%s", filepath.Base(f), name, text, full[name])
			}
		}
	}
	if n == 0 {
		t.Fatal("no example with links was compared")
	}
}

const wholeNode = `hostname: fw-a
links:
  - {name: ens16, kind: ethernet, match: {name: ens16}}
  - {name: wan0, kind: vlan, parent: ens16, id: 100}
  - {name: lan0, kind: vlan, parent: ens16, id: 200}
wan:
  link: wan0
  address: 203.0.113.2/29
  gateway: 203.0.113.1
lan:
  link: lan0
  address: 192.168.77.21/24
  dhcp: {enabled: false}
`

// TestLinks_RCLI121_WholeNodeIsCheckedAndEveryAddressComesUp: a node.yml with roles is checked whole and every address it holds is written, the WAN's
// included (owner, 2026-12-29: "If the admin starts interfaces or addresses, we should trust them"); an invalid one writes nothing.
func TestLinks_RCLI121_WholeNodeIsCheckedAndEveryAddressComesUp(t *testing.T) {
	root := box(t, "ens16")
	_ = os.MkdirAll(filepath.Join(root, "etc/dmz"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/dmz/node.yml"), []byte(wholeNode), 0o644)
	rc, out, e := run(t, root, nil, "apply", "--root", root)
	if rc != 0 {
		t.Fatalf("%d %s %s", rc, out, e)
	}
	nd := filepath.Join(root, "etc/systemd/network")
	if got := read(t, filepath.Join(nd, "10-dmz-wan.network")); !strings.Contains(got, "Address=203.0.113.2/29") {
		t.Errorf("wan:\n%s", got)
	}
	if got := read(t, filepath.Join(nd, "10-dmz-lan.network")); !strings.Contains(got, "Address=192.168.77.21/24") {
		t.Errorf("lan:\n%s", got)
	}
	files, _ := filepath.Glob(filepath.Join(nd, "*"))
	for _, f := range files {
		if strings.Contains(read(t, f), "Forward") {
			t.Errorf("%s turns forwarding on", f)
		}
	}
	bad := t.TempDir()
	_ = os.MkdirAll(filepath.Join(bad, "etc/dmz"), 0o755)
	_ = os.WriteFile(filepath.Join(bad, "etc/dmz/node.yml"), []byte(strings.Split(wholeNode, "lan:")[0]), 0o644)
	if rc, _, e := run(t, bad, nil, "apply", "--root", bad); rc == 0 || !strings.Contains(e, "node.yml has no lan yet") {
		t.Errorf("invalid: %d %s", rc, e)
	}
	if _, err := os.Stat(filepath.Join(bad, "etc/systemd/network")); err == nil {
		t.Error("an invalid node.yml wrote files")
	}
}

func managerRunner(units map[string][2]string) *apply.FakeRunner {
	fr := &apply.FakeRunner{}
	for u, st := range units {
		q := regexp.QuoteMeta(u)
		fr.On(`^systemctl( --root=\S+)? is-enabled `+q+`$`, apply.Result{Stdout: st[0] + "\n"})
		fr.On(`^systemctl is-active `+q+`$`, apply.Result{Stdout: st[1] + "\n"})
	}
	return fr
}

// TestLinks_RCLI122_ARunningManagerRefusesALiveApply: on the running box, a running NetworkManager stops a live apply before anything is written; with
// --at-boot it is disabled, never stopped, and the files are written.
func TestLinks_RCLI122_ARunningManagerRefusesALiveApply(t *testing.T) {
	root := box(t, "ens16")
	_ = os.MkdirAll(filepath.Join(root, "etc/dmz"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/dmz/node.yml"), []byte(wholeNode), 0o644)
	fr := managerRunner(map[string][2]string{"NetworkManager.service": {"enabled", "active"}})
	rc, _, e := run(t, root, fr, "apply")
	if rc == 0 || !strings.Contains(e, "NetworkManager.service") || !strings.Contains(e, "--at-boot") || !strings.Contains(e, "dmzctl host takeover") {
		t.Fatalf("live apply beside NetworkManager: %d %s", rc, e)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/systemd/network")); err == nil {
		t.Error("the refused apply wrote files")
	}
	rc, out, e := run(t, root, fr, "apply", "--at-boot")
	if rc != 0 {
		t.Fatalf("--at-boot: %d %s %s", rc, out, e)
	}
	if !logHas(fr, `^systemctl disable NetworkManager\.service$`) || logHas(fr, `systemctl (stop|disable --now)`) {
		t.Errorf("NetworkManager must be disabled and not stopped: %v", fr.Log)
	}
	if !strings.Contains(out, "still running until the reboot") || !strings.Contains(out, "next boot") {
		t.Errorf("output:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/systemd/network/10-dmz-lan.network")); err != nil {
		t.Errorf("--at-boot wrote no files: %v", err)
	}
}

// TestLinks_RCLI122_DebianIfupdownAndNetplan: on Debian, ifupdown's networking.service is disabled (never stopped: its stop runs ifdown -a) and ifup@ is
// masked; netplan's YAML is moved aside and cloud-init's network configuration turned off, from the installer as on the box.
func TestLinks_RCLI122_DebianIfupdownAndNetplan(t *testing.T) {
	root := box(t, "ens16")
	_ = os.MkdirAll(filepath.Join(root, "etc/dmz"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/dmz/node.yml"), []byte(wholeNode), 0o644)
	_ = os.MkdirAll(filepath.Join(root, "etc/netplan"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/netplan/50-cloud-init.yaml"), []byte("network: {}\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(root, "etc/cloud/cloud.cfg.d"), 0o755)
	fr := managerRunner(map[string][2]string{"networking.service": {"enabled", "inactive"}})
	rc, out, e := run(t, root, fr, "apply", "--root", root)
	if rc != 0 {
		t.Fatalf("%d %s %s", rc, out, e)
	}
	if !logHas(fr, `^systemctl --root=\S+ disable networking\.service$`) || !logHas(fr, `^systemctl --root=\S+ mask ifup@\.service$`) {
		t.Errorf("ifupdown: %v", fr.Log)
	}
	if logHas(fr, `stop`) {
		t.Errorf("something was stopped: %v", fr.Log)
	}
	if _, err := os.Stat(filepath.Join(root, "var/lib/dmz/links-aside/netplan/50-cloud-init.yaml")); err != nil {
		t.Errorf("netplan YAML not moved aside: %v", err)
	}
	if got := read(t, filepath.Join(root, "etc/cloud/cloud.cfg.d/99-dmz-network.cfg")); !strings.Contains(got, "network: {config: disabled}") {
		t.Errorf("cloud-init: %s", got)
	}
}

// TestLinks_RCLI121_ForwardingOffWithoutDmzd: a live apply with no dmzd running turns IPv4 and IPv6 forwarding off; with dmzd active it leaves them.
func TestLinks_RCLI121_ForwardingOffWithoutDmzd(t *testing.T) {
	for _, dmzd := range []string{"inactive", "active"} {
		root := box(t, "ens16")
		_ = os.MkdirAll(filepath.Join(root, "etc/dmz"), 0o755)
		_ = os.WriteFile(filepath.Join(root, "etc/dmz/node.yml"), []byte(wholeNode), 0o644)
		v4, v6 := filepath.Join(root, "proc/sys/net/ipv4/ip_forward"), filepath.Join(root, "proc/sys/net/ipv6/conf/all/forwarding")
		for _, p := range []string{v4, v6} {
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			_ = os.WriteFile(p, []byte("1\n"), 0o644)
		}
		fr := &apply.FakeRunner{}
		fr.On(`^systemctl is-active dmzd\.service$`, apply.Result{Stdout: dmzd + "\n"})
		if rc, out, e := run(t, root, fr, "apply"); rc != 0 {
			t.Fatalf("%s: %d %s %s", dmzd, rc, out, e)
		}
		want := map[string]string{"inactive": "0", "active": "1"}[dmzd]
		for _, p := range []string{v4, v6} {
			if got := strings.TrimSpace(read(t, p)); got != want {
				t.Errorf("dmzd %s: %s is %s, want %s", dmzd, p, got, want)
			}
		}
		if !logHas(fr, `^networkctl reload$`) {
			t.Errorf("dmzd %s: no networkctl reload: %v", dmzd, fr.Log)
		}
	}
}

const legacyMain = `schema_version: 2
# the firewall of the pair
firewall:
  lan_to_wan: allow
links:
  - {name: trunk0, kind: ethernet, match: {name: %s}}
  - {name: wan0, kind: vlan, parent: trunk0, id: 100}
`

// TestLinks_RCLI123_LinksLeftInDmzdYml: a links: in dmzd.yml stops add and apply with what it names and the one command that settles it: --discard when
// it names a NIC this box does not have (another node's, from a copied dmzd.yml), --move when every NIC is here. --discard keeps the rest of dmzd.yml and
// its comments; --move puts the links into node.yml; each keeps a .bak.
func TestLinks_RCLI123_LinksLeftInDmzdYml(t *testing.T) {
	for _, tc := range []struct {
		nic, want, verb string
	}{
		{"ens18", "dmzctl links legacy --discard   they name NICs this box does not have", "--discard"},
		{"ens16", "dmzctl links legacy --move      they name this box's NICs", "--move"},
	} {
		root := box(t, "ens16")
		_ = os.MkdirAll(filepath.Join(root, "etc/dmz"), 0o755)
		mp := filepath.Join(root, "etc/dmz/dmzd.yml")
		_ = os.WriteFile(mp, []byte(strings.Replace(legacyMain, "%s", tc.nic, 1)), 0o640)
		rc, _, e := run(t, root, nil, "add", "vlan", "lan0", "--on", "ens16", "--id", "200")
		if rc == 0 || !strings.Contains(e, tc.want) || !strings.Contains(e, "wan0") {
			t.Fatalf("%s: add: %d %s", tc.nic, rc, e)
		}
		if strings.Contains(e, "config migrate") {
			t.Errorf("%s: names a command that does not move links: %s", tc.nic, e)
		}
		if rc, _, e := run(t, root, nil, "apply"); rc == 0 || !strings.Contains(e, tc.want) {
			t.Errorf("%s: apply: %d %s", tc.nic, rc, e)
		}
		if rc, out, e := run(t, root, nil, "legacy", tc.verb); rc != 0 {
			t.Fatalf("%s: legacy %s: %d %s %s", tc.nic, tc.verb, rc, out, e)
		}
		main := read(t, mp)
		if strings.Contains(main, "links") || !strings.Contains(main, "# the firewall of the pair") || !strings.Contains(main, "lan_to_wan: allow") {
			t.Errorf("%s: dmzd.yml after %s:\n%s", tc.nic, tc.verb, main)
		}
		if !strings.Contains(read(t, mp+".bak"), "links:") {
			t.Errorf("%s: no dmzd.yml.bak", tc.nic)
		}
		np := filepath.Join(root, "etc/dmz/node.yml")
		node, _ := os.ReadFile(np)
		if moved := strings.Contains(string(node), "name: trunk0"); moved != (tc.verb == "--move") {
			t.Errorf("%s: node.yml after %s:\n%s", tc.nic, tc.verb, node)
		}
		if tc.verb == "--discard" {
			if rc, _, e := run(t, root, nil, "add", "vlan", "lan0", "--on", "ens16", "--id", "200", "--root", root); rc != 0 {
				t.Errorf("add after --discard: %d %s", rc, e)
			}
		}
	}
	// node.yml with links of its own: --move would put two sets in effect
	root := box(t, "ens16")
	_ = os.MkdirAll(filepath.Join(root, "etc/dmz"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/dmz/dmzd.yml"), []byte(strings.Replace(legacyMain, "%s", "ens16", 1)), 0o640)
	_ = os.WriteFile(filepath.Join(root, "etc/dmz/node.yml"), []byte("links:\n  - {name: ens16, kind: ethernet, match: {name: ens16}}\n"), 0o644)
	if rc, _, e := run(t, root, nil, "legacy", "--move"); rc == 0 || !strings.Contains(e, "has links of its own") {
		t.Errorf("--move beside node.yml's links: %d %s", rc, e)
	}
}

// TestLinks_RCLI124_RoleSetsTheAddressesByCommand: the LAN, then the WAN, then a plain interface, each by command on a link of node.yml. With only the LAN
// set node.yml is written and the files wait (the command for the WAN is named); once both are set every address is in the networkd files.
func TestLinks_RCLI124_RoleSetsTheAddressesByCommand(t *testing.T) {
	root := box(t, "ens16")
	_ = os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/hostname"), []byte("FW0.example\n"), 0o644)
	for _, v := range [][2]string{{"wan0", "100"}, {"lan0", "200"}, {"mgmt0", "300"}} {
		if rc, _, e := run(t, root, nil, "add", "vlan", v[0], "--on", "ens16", "--id", v[1], "--root", root); rc != 0 {
			t.Fatalf("add %s: %d %s", v[0], rc, e)
		}
	}
	rc, out, e := run(t, root, nil, "role", "lan0", "lan", "--address", "192.168.77.21/24", "--root", root)
	if rc != 0 || !strings.Contains(out, "node.yml has no wan yet") || !strings.Contains(out, "dmzctl links role <LINK> wan") {
		t.Fatalf("lan alone: %d %s %s", rc, out, e)
	}
	nd := filepath.Join(root, "etc/systemd/network")
	if _, err := os.Stat(filepath.Join(nd, "10-dmz-lan.network")); err == nil {
		t.Error("files written with the WAN missing")
	}
	if rc, _, e := run(t, root, nil, "apply", "--root", root); rc == 0 || !strings.Contains(e, "no wan yet") {
		t.Errorf("apply with the WAN missing: %d %s", rc, e)
	}
	if rc, out, e := run(t, root, nil, "role", "wan0", "wan", "--address", "203.0.113.2/29", "--gateway", "203.0.113.1", "--root", root); rc != 0 {
		t.Fatalf("wan: %d %s %s", rc, out, e)
	}
	if rc, out, e := run(t, root, nil, "role", "mgmt0", "interface", "--address", "10.9.0.2/24", "--root", root); rc != 0 {
		t.Fatalf("interface: %d %s %s", rc, out, e)
	}
	for f, want := range map[string]string{"10-dmz-wan.network": "Address=203.0.113.2/29", "10-dmz-lan.network": "Address=192.168.77.21/24", "10-dmz-if-mgmt0.network": "Address=10.9.0.2/24"} {
		if got := read(t, filepath.Join(nd, f)); !strings.Contains(got, want) {
			t.Errorf("%s lacks %s:\n%s", f, want, got)
		}
	}
	node := read(t, filepath.Join(root, "etc/dmz/node.yml"))
	if !strings.Contains(node, "hostname: fw0.example") || !strings.Contains(node, "wan:\n  link: wan0") || !strings.Contains(node, "lan:\n  link: lan0") || strings.Contains(node, "mac") {
		t.Errorf("node.yml:\n%s", node)
	}
	// the WAN moved to DHCP: no gateway left
	if rc, _, e := run(t, root, nil, "role", "wan0", "wan", "--dhcp", "--root", root); rc != 0 {
		t.Fatalf("wan dhcp: %d %s", rc, e)
	}
	if node := read(t, filepath.Join(root, "etc/dmz/node.yml")); !strings.Contains(node, "address: dhcp") || strings.Contains(node, "gateway: 203.0.113.1") {
		t.Errorf("wan dhcp:\n%s", node)
	}
	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"role", "nope", "lan", "--address", "10.1.1.1/24"}, `node.yml has no link "nope"`},
		{[]string{"role", "wan0", "lan", "--address", "10.1.1.1/24"}, "wan0 is the wan link already"},
		{[]string{"role", "wan0", "wan", "--address", "203.0.113.2/29"}, "wan.gateway: required"},
		{[]string{"role", "wan0", "wan", "--address", "203.0.113.2/29", "--gateway", "198.51.100.1"}, "must be an address inside the WAN's network"},
		{[]string{"role", "lan0", "lan", "--gateway", "192.168.77.1"}, "--gateway, --dhcp and --dns are for the WAN"},
		{[]string{"role", "lan0", "lan", "--peer", "192.168.77.1"}, "--peer and --as are for the HA link"},
		{[]string{"role", "lan0", "dmz"}, "one of wan, lan, interface, ha"},
	} {
		if rc, _, e := run(t, root, nil, append(tc.argv, "--root", root)...); rc == 0 || !strings.Contains(e, tc.want) {
			t.Errorf("%v: %d %s", tc.argv, rc, e)
		}
	}
}

// TestLinks_RCLI121_AVLANIdHeldByAnotherDeviceIsNamed: the installer's ens16.200 holds VLAN 200, so node.yml's lan0 cannot come up beside it; the apply
// says so and names the two ways (field 2026-12-29: lan0 stayed absent with no word why).
func TestLinks_RCLI121_AVLANIdHeldByAnotherDeviceIsNamed(t *testing.T) {
	root := box(t, "ens16")
	_ = os.MkdirAll(filepath.Join(root, "etc/dmz"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/dmz/node.yml"), []byte(wholeNode), 0o644)
	_ = os.MkdirAll(filepath.Join(root, "proc/net/vlan"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "proc/net/vlan/config"), []byte("VLAN Dev name    | VLAN ID\nName-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD\n"+
		"ens16.200      | 200  | ens16\nwan0      | 100  | ens16\n"), 0o600)
	rc, out, e := run(t, root, nil, "apply")
	if rc != 0 || !strings.Contains(out, "VLAN 200 on ens16 is held by ens16.200") || !strings.Contains(out, "ip link delete ens16.200") || strings.Contains(out, "VLAN 100") {
		t.Errorf("%d %s %s", rc, out, e)
	}
}

// TestLinks_RCLI120_NoApplyTouchesNothingOnTheNetwork: the guide's C2 (option 2, owner 2026-12-29: no address before the firewall): with --no-apply the
// links and roles go into node.yml and nothing else happens, also beside a running NetworkManager or ifupdown: no networkd file, no systemctl, nothing moved.
func TestLinks_RCLI120_NoApplyTouchesNothingOnTheNetwork(t *testing.T) {
	root := box(t, "ens16")
	nd := filepath.Join(root, "etc/systemd/network")
	_ = os.MkdirAll(nd, 0o755)
	_ = os.WriteFile(filepath.Join(nd, "20-installer.network"), []byte("[Match]\nName=ens16.200\n"), 0o644)
	fr := managerRunner(map[string][2]string{"networking.service": {"enabled", "active"}})
	for _, argv := range [][]string{
		{"add", "vlan", "wan0", "--on", "ens16", "--id", "100", "--no-apply"},
		{"add", "vlan", "lan0", "--on", "ens16", "--id", "200", "--no-apply"},
		{"role", "lan0", "lan", "--address", "192.168.77.21/24", "--no-apply"},
		{"role", "wan0", "wan", "--address", "203.0.113.10/29", "--gateway", "203.0.113.9", "--no-apply"},
	} {
		if rc, out, e := run(t, root, fr, argv...); rc != 0 {
			t.Fatalf("%v: %d %s %s", argv, rc, out, e)
		}
	}
	ents, _ := os.ReadDir(nd)
	if len(ents) != 1 || ents[0].Name() != "20-installer.network" {
		t.Errorf("the network directory changed: %v", ents)
	}
	if len(fr.Log) != 0 {
		t.Errorf("commands ran: %v", fr.Log)
	}
	if node := read(t, filepath.Join(root, "etc/dmz/node.yml")); !strings.Contains(node, "address: 203.0.113.10/29") || !strings.Contains(node, "address: 192.168.77.21/24") {
		t.Errorf("node.yml:\n%s", node)
	}
}

// TestLinks_RCLI124_RolesWithoutAddressesAndTheHALink: Q-CFG-18 (owner, 2026-12-30: "We should be able to create the links, assign the roles to
// interfaces, and only selectively add specific addresses"). A role without an address is written and the files wait, naming what is missing; a role
// given again without --address keeps its address. The HA role writes the node's own side only (role, link, address, peer); the VIPs come from dmzd.yml's
// ha_shared, and until dmzd.yml has them node.yml is written and the files wait.
func TestLinks_RCLI124_RolesWithoutAddressesAndTheHALink(t *testing.T) {
	root := box(t, "ens16")
	_ = os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/hostname"), []byte("fw0\n"), 0o644)
	for _, v := range [][2]string{{"wan0", "100"}, {"lan0", "200"}, {"ha0", "900"}} {
		if rc, _, e := run(t, root, nil, "add", "vlan", v[0], "--on", "ens16", "--id", v[1], "--root", root); rc != 0 {
			t.Fatalf("add %s: %d %s", v[0], rc, e)
		}
	}
	nd := filepath.Join(root, "etc/systemd/network")
	dmzFiles := func() []string {
		var out []string
		m, _ := filepath.Glob(filepath.Join(nd, "10-dmz-*.network"))
		for _, f := range m {
			if !strings.Contains(f, "10-dmz-link-") { // the links' own files, written by links add
				out = append(out, f)
			}
		}
		return out
	}
	rc, out, e := run(t, root, nil, "role", "lan0", "lan", "--root", root)
	if rc != 0 || !strings.Contains(out, "the LAN is lan0: no address yet") || !strings.Contains(out, "node.yml has no wan and no lan address yet") {
		t.Fatalf("lan without an address: %d %s %s", rc, out, e)
	}
	rc, out, e = run(t, root, nil, "role", "wan0", "wan", "--root", root)
	if rc != 0 || !strings.Contains(out, "no wan address and no lan address") || len(dmzFiles()) != 0 {
		t.Fatalf("wan without an address: %d %s %s %v", rc, out, e, dmzFiles())
	}
	if rc, out, e := run(t, root, nil, "role", "lan0", "lan", "--address", "192.168.77.21/24", "--root", root); rc != 0 || !strings.Contains(out, "no wan address yet") {
		t.Fatalf("lan address: %d %s %s", rc, out, e)
	}
	if rc, out, e := run(t, root, nil, "role", "wan0", "wan", "--address", "203.0.113.10/29", "--gateway", "203.0.113.9", "--root", root); rc != 0 || len(dmzFiles()) == 0 {
		t.Fatalf("wan address: %d %s %s", rc, out, e)
	}
	if rc, _, e := run(t, root, nil, "role", "lan0", "lan", "--root", root); rc != 0 || !strings.Contains(read(t, filepath.Join(root, "etc/dmz/node.yml")), "address: 192.168.77.21/24") {
		t.Fatalf("the role again without --address keeps the address: %d %s", rc, e)
	}
	// the HA link: --as is needed once, the peer inside the link's network
	if rc, _, e := run(t, root, nil, "role", "ha0", "ha", "--address", "192.168.255.1/30", "--peer", "192.168.255.2", "--root", root); rc == 0 || !strings.Contains(e, "--as primary|secondary") {
		t.Errorf("ha without --as: %d %s", rc, e)
	}
	if rc, _, e := run(t, root, nil, "role", "ha0", "ha", "--address", "192.168.255.1/30", "--peer", "10.0.0.2", "--as", "primary", "--root", root); rc == 0 || !strings.Contains(e, "must be the other node's address inside 192.168.255.0/30") {
		t.Errorf("a peer outside the link: %d %s", rc, e)
	}
	rc, out, e = run(t, root, nil, "role", "ha0", "ha", "--address", "192.168.255.1/30", "--peer", "192.168.255.2", "--as", "primary", "--root", root)
	if rc != 0 || !strings.Contains(out, "no shared HA addresses (dmzd.yml's ha_shared)") || !strings.Contains(out, "copy dmzd.yml from the other node") {
		t.Fatalf("ha before dmzd.yml has the VIPs: %d %s %s", rc, out, e)
	}
	node := read(t, filepath.Join(root, "etc/dmz/node.yml"))
	for _, want := range []string{"role: primary", "link: ha0", "address: 192.168.255.1/30", "peer: 192.168.255.2", "enabled: true"} {
		if !strings.Contains(node, want) {
			t.Errorf("node.yml lacks %q:\n%s", want, node)
		}
	}
	if strings.Contains(node, "vip") || strings.Contains(node, "vrid") || strings.Contains(node, "secret") {
		t.Errorf("node.yml holds a shared ha key:\n%s", node)
	}
	// the pair's dmzd.yml, copied from the other node: the VIPs in ha_shared; now the whole node renders, the HA link with its address
	_ = os.WriteFile(filepath.Join(root, "etc/dmz/dmzd.yml"), []byte("schema_version: 2\nha_shared:\n  vip: {lan: 192.168.77.1/24, wan: 203.0.113.12/29}\n"+
		"  auth_pass_file: /etc/dmz/ha/vrrp.secret\n  sync_key_file: /etc/dmz/ha/sync.key\n"), 0o600)
	if rc, out, e := run(t, root, nil, "apply", "--root", root); rc != 0 {
		t.Fatalf("apply with ha_shared: %d %s %s", rc, out, e)
	}
	if got := read(t, filepath.Join(nd, "10-dmz-ha.network")); !strings.Contains(got, "Address=192.168.255.1/30") {
		t.Errorf("10-dmz-ha.network:\n%s", got)
	}
}

// TestLinks_RCFG68_NodeYmlFollowsThePairsSchema: a node.yml started by `links` with no dmzd.yml is at the newest schema; a node.yml at 2 follows a
// dmzd.yml at 3 copied from the other node (after its migration) at the next role.
func TestLinks_RCFG68_NodeYmlFollowsThePairsSchema(t *testing.T) {
	root := box(t, "ens16")
	np := filepath.Join(root, "etc/dmz/node.yml")
	if rc, out, e := run(t, root, nil, "add", "vlan", "lan0", "--on", "ens16", "--id", "200", "--root", root); rc != 0 {
		t.Fatalf("%d %s %s", rc, out, e)
	}
	if rc, out, e := run(t, root, nil, "role", "lan0", "lan", "--no-apply", "--root", root); rc != 0 {
		t.Fatalf("%d %s %s", rc, out, e)
	}
	if n := read(t, np); !strings.Contains(n, "schema_version: 3") {
		t.Errorf("a new node.yml is at the newest schema:\n%s", n)
	}
	_ = os.WriteFile(np, []byte(strings.Replace(read(t, np), "schema_version: 3", "schema_version: 2", 1)), 0o600)
	_ = os.WriteFile(filepath.Join(root, "etc/dmz/dmzd.yml"), []byte("schema_version: 3\nfirewall:\n  lan_to_wan: allow\n"), 0o600)
	rc, out, e := run(t, root, nil, "role", "lan0", "lan", "--no-apply", "--root", root)
	if rc != 0 || !strings.Contains(out, "schema_version 3, as dmzd.yml") {
		t.Fatalf("%d %s %s", rc, out, e)
	}
	if n := read(t, np); !strings.Contains(n, "schema_version: 3") {
		t.Errorf("node.yml follows dmzd.yml:\n%s", n)
	}
}

// TestLinks_RCLI124_LegacyMoveBesideRoles (field, 2026-12-31): a node.yml with its roles (lan, wan) and a dmzd.yml that still holds links:
// --move checks node.yml with the links beside dmzd.yml as it will be (without them), not as it is: before, the merge refused the links in both.
func TestLinks_RCLI124_LegacyMoveBesideRoles(t *testing.T) {
	root := box(t, "ens16")
	for _, v := range [][2]string{{"wan0", "100"}, {"lan0", "200"}} {
		if rc, _, e := run(t, root, nil, "add", "vlan", v[0], "--on", "ens16", "--id", v[1], "--root", root); rc != 0 {
			t.Fatalf("add %s: %d %s", v[0], rc, e)
		}
	}
	for _, r := range [][]string{{"lan0", "lan", "--address", "192.168.77.21/24"}, {"wan0", "wan", "--dhcp"}} {
		if rc, out, e := run(t, root, nil, append(append([]string{"role"}, r...), "--no-apply", "--root", root)...); rc != 0 {
			t.Fatalf("role %v: %d %s %s", r, rc, out, e)
		}
	}
	np, mp := filepath.Join(root, "etc/dmz/node.yml"), filepath.Join(root, "etc/dmz/dmzd.yml")
	nb, _ := os.ReadFile(np)
	var links string // node.yml's top-level links: block, as text
	in := false
	for _, l := range strings.SplitAfter(string(nb), "\n") {
		if l != "" && l[0] != ' ' && l[0] != '-' {
			in = strings.HasPrefix(l, "links:")
		}
		if in {
			links += l
		}
	}
	rest, _, _ := config.DropKey(nb, "links")
	_ = os.WriteFile(np, rest, 0o644)
	_ = os.WriteFile(mp, []byte("schema_version: 3\nfirewall:\n  lan_to_wan: allow\n"+links), 0o640)
	rc, out, e := run(t, root, nil, "legacy", "--move", "--root", root)
	if rc != 0 || !strings.Contains(out, "moved the links") {
		t.Fatalf("--move beside roles: %d %s %s", rc, out, e)
	}
	if n, m := read(t, np), read(t, mp); !strings.Contains(n, "links:") || strings.Contains(m, "links") {
		t.Errorf("after the move:\nnode.yml\n%s\ndmzd.yml\n%s", n, m)
	}
}

// TestLinks_RCLI124_AddressInTheRangeSaysWhatToDo (field, 2026-12-31): a LAN address inside the pair's DHCP range (dmzd.yml copied from the
// other node) is refused, and the message says which file holds which and gives the command with the first free address outside the range.
func TestLinks_RCLI124_AddressInTheRangeSaysWhatToDo(t *testing.T) {
	root := box(t, "ens16")
	for _, v := range [][2]string{{"wan0", "100"}, {"lan0", "200"}} {
		if rc, _, e := run(t, root, nil, "add", "vlan", v[0], "--on", "ens16", "--id", v[1], "--root", root); rc != 0 {
			t.Fatalf("add %s: %d %s", v[0], rc, e)
		}
	}
	_ = os.WriteFile(filepath.Join(root, "etc/dmz/dmzd.yml"), []byte("schema_version: 3\nfirewall:\n  lan_to_wan: allow\nzones:\n  lan0:\n    dhcp:\n      enabled: true\n      range: 192.168.77.1 - 192.168.77.200\n"), 0o640)
	if rc, out, e := run(t, root, nil, "role", "wan0", "wan", "--dhcp", "--no-apply", "--root", root); rc != 0 {
		t.Fatalf("wan: %d %s %s", rc, out, e)
	}
	rc, out, e := run(t, root, nil, "role", "lan0", "lan", "--address", "192.168.77.150/24", "--no-apply", "--root", root)
	if rc == 0 {
		t.Fatalf("an address inside the range is refused: %s", out)
	}
	for _, want := range []string{"lan.dhcp.range: contains lan.address (192.168.77.150)", "inside the DHCP range 192.168.77.1 - 192.168.77.200",
		"the pair's (dmzd.yml, zones)", "dmzctl links role lan0 lan --address 192.168.77.201/24 --no-apply"} {
		if !strings.Contains(e, want) {
			t.Errorf("the message lacks %q:\n%s", want, e)
		}
	}
	if rc, out, e := run(t, root, nil, "role", "lan0", "lan", "--address", "192.168.77.201/24", "--no-apply", "--root", root); rc != 0 {
		t.Errorf("the suggested address is taken: %d %s %s", rc, out, e)
	}
}
