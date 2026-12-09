// SPDX-License-Identifier: GPL-2.0-only

package iface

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
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

var anyMAC = regexp.MustCompile(`[0-9a-f]{2}(:[0-9a-f]{2}){5}`)

func example(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func runIt(t *testing.T, root string, argv ...string) (int, string, string) {
	t.Helper()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Runner: &apply.FakeRunner{},
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return ""
		},
		Now: time.Now, Ctx: context.Background()}
	rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, argv)
	return rc, out.String(), errb.String()
}

func put(t *testing.T, root, content string) string {
	t.Helper()
	p := paths.RP(root, paths.Config)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

func fakeNIC(t *testing.T, root, name, mac, state string) {
	t.Helper()
	d := filepath.Join(root, "sys/class/net", name)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	for f, v := range map[string]string{"address": mac, "operstate": state} {
		if err := os.WriteFile(filepath.Join(d, f), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// bed is a box with the WAN on enp1s0, the LAN on enp2s0 and two free NICs.
func bed(t *testing.T) (root, cfg string) {
	t.Helper()
	root = t.TempDir()
	cfg = put(t, root, example(t))
	fakeNIC(t, root, "lo", "00:00:00:00:00:00", "unknown")
	fakeNIC(t, root, "enp1s0", "aa:bb:cc:dd:ee:01", "up")
	fakeNIC(t, root, "enp2s0", "AA:BB:CC:DD:EE:02", "up")
	fakeNIC(t, root, "enp3s0", "aa:bb:cc:dd:ee:03", "down")
	fakeNIC(t, root, "enp4s0", "aa:bb:cc:dd:ee:04", "down")
	return
}

func loadValid(t *testing.T, cfg string) *config.Map {
	t.Helper()
	m, err := cli.LoadConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(m); len(errs) > 0 {
		t.Fatalf("the validator refuses the result: %v", errs)
	}
	return m
}

func macOf(t *testing.T, cfg, role string) string {
	t.Helper()
	for _, r := range rolesOf(loadValid(t, cfg)) {
		if r.label == role {
			return r.mac()
		}
	}
	t.Fatalf("no role %s", role)
	return ""
}

// R-CLI-108: one line per NIC (name, state, MAC, role or free), the renamed hint, no loopback, and a role whose MAC is on no NIC is MISSING with the fix.
func TestList_RCLI108_OneLinePerNic(t *testing.T) {
	root, cfg := bed(t)
	rc, out, e := runIt(t, root, "iface", "list")
	if rc != 0 {
		t.Fatalf("%d %s", rc, e)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	want := []string{
		"enp1s0       UP       aa:bb:cc:dd:ee:01  wan (renamed to wan0)",
		"enp2s0       UP       aa:bb:cc:dd:ee:02  lan (renamed to lan0)",
		"enp3s0       DOWN     aa:bb:cc:dd:ee:03  free",
		"enp4s0       DOWN     aa:bb:cc:dd:ee:04  free",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", out, strings.Join(want, "\n"))
	}
	// the LAN card is replaced: its MAC is on no NIC now
	if err := os.RemoveAll(filepath.Join(root, "sys/class/net/enp2s0")); err != nil {
		t.Fatal(err)
	}
	_, out, _ = runIt(t, root, "iface", "list")
	var miss string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "MISSING") {
			miss = l
		}
	}
	if !strings.HasPrefix(miss, "lan0 ") || !strings.Contains(miss, "dmzctl iface assign lan <NIC>") {
		t.Errorf("MISSING line: %q\n%s", miss, out)
	}
	if strings.Contains(out, "enp2s0") || strings.Contains(out, "\nlo ") {
		t.Errorf("listed a NIC that is gone or lo:\n%s", out)
	}
	_ = cfg
}

// R-CLI-108: with no configuration every NIC is free (the list needs no config).
func TestList_RCLI108_NoConfigAllFree(t *testing.T) {
	root := t.TempDir()
	fakeNIC(t, root, "enp1s0", "aa:bb:cc:dd:ee:01", "up")
	rc, out, _ := runIt(t, root, "iface", "list")
	if rc != 0 || !strings.Contains(out, "free") {
		t.Errorf("%d %s", rc, out)
	}
}

// R-CLI-109: assign by name writes the NIC's MAC (read from the system, lower case), the result validates, a second run is "no change", and neither
// the happy path's output nor its arguments contain a typed MAC.
func TestAssign_RCLI109_ByName(t *testing.T) {
	root, cfg := bed(t)
	rc, out, e := runIt(t, root, "iface", "assign", "lan", "enp3s0", "--no-apply")
	if rc != 0 {
		t.Fatalf("%d\n%s\n%s", rc, out, e)
	}
	if got := macOf(t, cfg, "lan"); got != "aa:bb:cc:dd:ee:03" {
		t.Errorf("lan mac %s", got)
	}
	if macOf(t, cfg, "wan") != "aa:bb:cc:dd:ee:01" {
		t.Error("the WAN changed")
	}
	rc, out, _ = runIt(t, root, "iface", "assign", "lan", "enp3s0", "--no-apply")
	if rc != 0 || !strings.Contains(out, "no change") {
		t.Errorf("repeat: %d %s", rc, out)
	}
	_, out, _ = runIt(t, root, "iface", "list")
	if !strings.Contains(out, "enp3s0") || !strings.Contains(out, "lan (renamed to lan0)") || !strings.Contains(out, "enp2s0       UP       aa:bb:cc:dd:ee:02  free") {
		t.Errorf("list after:\n%s", out)
	}
}

// R-CLI-109: --mac is the optional alternative to the name, and the two together are refused.
func TestAssign_RCLI109_ByMac(t *testing.T) {
	root, cfg := bed(t)
	if rc, out, e := runIt(t, root, "iface", "assign", "lan", "--mac", "AA-BB-CC-DD-EE-04", "--no-apply"); rc != 0 {
		t.Fatalf("%d\n%s\n%s", rc, out, e)
	}
	if got := macOf(t, cfg, "lan"); got != "aa:bb:cc:dd:ee:04" {
		t.Errorf("lan mac %s", got)
	}
	for _, tc := range []struct {
		name string
		argv []string
		want string
	}{
		{"both", []string{"lan", "enp3s0", "--mac", "aa:bb:cc:dd:ee:03"}, "not both"},
		{"neither", []string{"lan"}, "say which NIC"},
		{"bad mac", []string{"lan", "--mac", "xyz"}, "not a MAC"},
		{"mac not here", []string{"lan", "--mac", "aa:bb:cc:dd:ee:99"}, "no such NIC"},
	} {
		rc, _, e := runIt(t, root, append([]string{"iface", "assign"}, append(tc.argv, "--no-apply")...)...)
		if rc == 0 || !strings.Contains(e, tc.want) {
			t.Errorf("%s: %d %s", tc.name, rc, e)
		}
	}
}

// R-CLI-109: the refusals. A NIC another role holds; an unknown NIC lists the free NIC names and no MAC; an unknown role lists the roles. Nothing is
// written, and --dry-run writes nothing either.
func TestAssign_RCLI109_Refusals(t *testing.T) {
	root, cfg := bed(t)
	before, _ := os.ReadFile(cfg)
	for _, tc := range []struct {
		name string
		argv []string
		want []string
		not  string
	}{
		{"held by wan", []string{"lan", "enp1s0"}, []string{"enp1s0 is the wan NIC already"}, ""},
		{"unknown nic", []string{"lan", "eth9"}, []string{"no such NIC", "enp3s0, enp4s0"}, "aa:bb"},
		{"unknown role", []string{"dmz", "enp3s0"}, []string{`no role "dmz"`, "wan, lan", "usage: dmzctl iface assign ROLE NIC"}, ""},
		{"nic in the role place, held", []string{"enp1s0", "lan"}, []string{"is a NIC, and the role comes first", "dmzctl iface assign wan enp1s0", "changes nothing"}, ""},
		{"nic in the role place, free", []string{"enp3s0", "help"}, []string{"is a NIC, and the role comes first", "dmzctl iface assign ROLE enp3s0"}, ""},
	} {
		rc, _, e := runIt(t, root, append([]string{"iface", "assign"}, append(tc.argv, "--no-apply")...)...)
		if rc == 0 {
			t.Errorf("%s: accepted", tc.name)
		}
		for _, w := range tc.want {
			if !strings.Contains(e, w) {
				t.Errorf("%s: %q missing from %s", tc.name, w, e)
			}
		}
		if tc.not != "" && anyMAC.MatchString(e) {
			t.Errorf("%s: a MAC is shown: %s", tc.name, e)
		}
	}
	rc, out, e := runIt(t, root, "iface", "assign", "lan", "enp3s0", "--dry-run")
	if rc != 0 || !strings.Contains(out, "aa:bb:cc:dd:ee:03") {
		t.Errorf("--dry-run: %d %s %s", rc, out, e)
	}
	if after, _ := os.ReadFile(cfg); string(after) != string(before) {
		t.Error("a refusal or --dry-run changed the file")
	}
}

// R-CLI-110: add puts a free NIC into a new zone with the code of `change zone add`: the lan: becomes a list, the first zone is kept, the new one has
// the NIC's MAC and the default range; a held NIC, a reserved name and an existing name are refused.
func TestAdd_RCLI110_NewZone(t *testing.T) {
	root, cfg := bed(t)
	rc, out, e := runIt(t, root, "iface", "add", "guest", "enp3s0", "--address", "10.30.0.1/24", "--domain", "guest.example.net", "--no-apply")
	if rc != 0 {
		t.Fatalf("%d\n%s\n%s", rc, out, e)
	}
	m := loadValid(t, cfg)
	lan, _ := m.Get("lan")
	zones, _ := lan.([]any)
	if len(zones) != 2 {
		t.Fatalf("lan: %v", lan)
	}
	if macOf(t, cfg, "lan0") != "aa:bb:cc:dd:ee:02" || macOf(t, cfg, "guest") != "aa:bb:cc:dd:ee:03" {
		t.Error("the macs are wrong")
	}
	z := zones[1].(*config.Map)
	dh, _ := z.Get("dhcp")
	if r, _ := dh.(*config.Map).Get("range"); r != "10.30.0.100 - 10.30.0.199" {
		t.Errorf("range %v", r)
	}
	_, out, _ = runIt(t, root, "iface", "list")
	if !strings.Contains(out, "guest") || strings.Contains(out, "enp3s0       DOWN     aa:bb:cc:dd:ee:03  free") {
		t.Errorf("list:\n%s", out)
	}
	for _, tc := range []struct {
		name string
		argv []string
		want string
	}{
		{"held", []string{"other", "enp1s0", "--address", "10.31.0.1/24"}, "enp1s0 is the wan NIC already"},
		{"reserved", []string{"wan", "enp4s0", "--address", "10.31.0.1/24"}, "not a name for a new zone"},
		{"exists", []string{"guest", "enp4s0", "--address", "10.31.0.1/24"}, "exists already"},
		{"no address", []string{"other", "enp4s0"}, "--address"},
		{"no nic", []string{"other", "eth9", "--address", "10.31.0.1/24"}, "enp4s0"},
		{"small", []string{"other", "enp4s0", "--address", "10.31.0.1/26"}, "--range"},
	} {
		rc, _, e := runIt(t, root, append([]string{"iface", "add"}, append(tc.argv, "--no-apply")...)...)
		if rc == 0 || !strings.Contains(e, tc.want) {
			t.Errorf("%s: %d %s", tc.name, rc, e)
		}
	}
	// by --mac, DHCP off
	if rc, _, e := runIt(t, root, "iface", "add", "iot", "--mac", "aa:bb:cc:dd:ee:04", "--address", "10.32.0.1/24", "--no-dhcp", "--no-apply"); rc != 0 {
		t.Errorf("--mac: %d %s", rc, e)
	}
	loadValid(t, cfg)
}

// R-CLI-111: rm removes a zone and frees its NIC; refuses the wan and ha roles, the only zone, and a zone something still names, listing it.
func TestRm_RCLI111_ReleaseAndRefusals(t *testing.T) {
	root, cfg := bed(t)
	if rc, _, e := runIt(t, root, "iface", "rm", "lan", "--no-apply"); rc == 0 || !strings.Contains(e, "only LAN zone") {
		t.Errorf("only zone: %d %s", rc, e)
	}
	for _, r := range []string{"wan", "ha"} {
		if rc, _, e := runIt(t, root, "iface", "rm", r, "--no-apply"); rc == 0 || !strings.Contains(e, "iface assign "+r) {
			t.Errorf("%s: %d %s", r, rc, e)
		}
	}
	if rc, _, e := runIt(t, root, "iface", "add", "guest", "enp3s0", "--address", "10.30.0.1/24", "--no-apply"); rc != 0 {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(cfg)
	withRef := strings.Replace(string(b), "firewall:\n", "firewall:\n  zones:\n    - {from: lan0, to: guest, action: allow}\n", 1)
	put(t, root, withRef)
	before, _ := os.ReadFile(cfg)
	rc, _, e := runIt(t, root, "iface", "rm", "guest", "--no-apply")
	if rc == 0 || !strings.Contains(e, "still named by") || !strings.Contains(e, "firewall.zones[0].to") {
		t.Errorf("referenced: %d %s", rc, e)
	}
	if after, _ := os.ReadFile(cfg); string(after) != string(before) {
		t.Error("a refusal changed the file")
	}
	if rc, _, e := runIt(t, root, "iface", "rm", "nozone", "--no-apply"); rc == 0 || !strings.Contains(e, "no zone") {
		t.Errorf("unknown: %d %s", rc, e)
	}
	// without the reference, and with --dry-run first
	put(t, root, string(b))
	if rc, _, e := runIt(t, root, "iface", "rm", "guest", "--dry-run"); rc != 0 {
		t.Fatal(e)
	}
	if after, _ := os.ReadFile(cfg); string(after) != string(b) {
		t.Error("--dry-run changed the file")
	}
	if rc, _, e := runIt(t, root, "iface", "rm", "guest", "--no-apply"); rc != 0 {
		t.Fatal(e)
	}
	loadValid(t, cfg)
	_, out, _ := runIt(t, root, "iface", "list")
	if !strings.Contains(out, "enp3s0       DOWN     aa:bb:cc:dd:ee:03  free") {
		t.Errorf("the NIC is not free:\n%s", out)
	}
}

// R-CLI-111: the ha role is refused before anything else, also when the configuration has an ha interface.
func TestRm_RCLI111_HaRole(t *testing.T) {
	root := t.TempDir()
	b, err := os.ReadFile("../../../reference/examples/gateway-ha-6in4.yml")
	if err != nil {
		t.Fatal(err)
	}
	put(t, root, string(b))
	rc, _, e := runIt(t, root, "iface", "rm", "ha", "--no-apply")
	if rc == 0 || !strings.Contains(e, "not released here") {
		t.Errorf("%d %s", rc, e)
	}
}
