// SPDX-License-Identifier: GPL-2.0-only

package migrate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/opnsense"
	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/parallel"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	c := cli.NewCtx("dmzctl")
	c.Stdout, c.Stderr = &out, &errb
	code := cli.Execute(c, Root(), args)
	return code, out.String(), errb.String()
}

func Root() *cli.Spec { return &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}} }

func TestMigrateOPNsense_RMIG1_WritesFilesAndExitCode(t *testing.T) {
	dir := t.TempDir()
	in := "../../migrate/opnsense/testdata/pair.xml"
	code, out, _ := run(t, "migrate", "opnsense", "--in", in, "--out", dir, "--mac", "ix0=02:00:00:00:00:01")
	if code != 1 || !strings.Contains(out, "does not validate yet") {
		t.Fatalf("missing MACs: code %d, out %q", code, out)
	}
	for _, f := range []string{"gateway.yml", "migration-report.md"} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Mode().Perm() != 0o640 {
			t.Errorf("%s: %v %v", f, err, st)
		}
	}
}

func TestMigrateOPNsense_BadArguments(t *testing.T) {
	for _, args := range [][]string{
		{"migrate", "opnsense", "--in", "/nonexistent.xml"},
		{"migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/pair.xml", "--mac", "ix0=nope"},
	} {
		if code, _, errs := run(t, args...); code == 0 || errs == "" {
			t.Errorf("%v: code %d, stderr %q", args, code, errs)
		}
	}
}

// R-RTG-9: the console names every BGP item that was not migrated, and never prints the neighbor's password.
func TestMigrateOPNsense_RRTG9_ConsoleWarnings(t *testing.T) {
	dir := t.TempDir()
	in := "../../migrate/opnsense/testdata/bgp.xml"
	code, out, errb := run(t, "migrate", "opnsense", "--in", in, "--out", dir, "--mac", "ix0=02:00:00:00:00:01", "--mac", "ix1=02:00:00:00:00:02")
	if code != 0 {
		t.Fatalf("code %d, out %q, err %q", code, out, errb)
	}
	for _, want := range []string{
		"warning: BGP, not migrated: neighbor `core0`: session authentication: not migrated, set it up by hand",
		"warning: BGP, not migrated: neighbor `core1`: route reflector client: not migrated",
		"warning: BGP, not migrated: graceful restart is on",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the console lacks %q\n%s", want, out)
		}
	}
	if strings.Contains(out+errb, "SECRET-BGP-PASSWORD") {
		t.Error("the console shows a BGP password")
	}
	if b, err := os.ReadFile(filepath.Join(dir, "gateway.yml")); err != nil || strings.Contains(string(b), "SECRET-BGP-PASSWORD") {
		t.Errorf("gateway.yml: %v", err)
	}
}

// R-MIG-13: --name DEV=NAME gives a device its name on the new host; a malformed value is refused.
func TestMigrateOPNsense_RMIG13_NameFlag(t *testing.T) {
	dir := t.TempDir()
	code, out, errb := run(t, "migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/lanvlan.xml", "--out", dir,
		"--mac", "vtnet0=02:00:00:00:00:01", "--mac", "vtnet1=02:00:00:00:00:02", "--name", "vtnet1=core0")
	if code != 0 {
		t.Fatalf("rc %d\n%s\n%s", code, out, errb)
	}
	b, err := os.ReadFile(filepath.Join(dir, "gateway.yml"))
	if err != nil || !strings.Contains(string(b), "- name: core0\n  kind: ethernet") {
		t.Errorf("the chosen name is not used (%v):\n%s", err, b)
	}
	if code, _, _ := run(t, "migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/lanvlan.xml", "--name", "vtnet1"); code == 0 {
		t.Error("--name without = must be refused")
	}
}

// R-MIG-14: the --ha-* flags write the ha section of an export that has no CARP addresses; a malformed zone address is refused.
func TestMigrateOPNsense_RMIG14_HAFlags(t *testing.T) {
	dir := t.TempDir()
	code, out, errb := run(t, "migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/lanvlan.xml", "--out", dir,
		"--mac", "vtnet0=02:00:00:00:00:01", "--mac", "vtnet1=02:00:00:00:00:02",
		"--ha-wan-vip", "203.0.113.3/29", "--ha-lan-vip", "10.20.0.254/24", "--ha-zone-vip", "kubernetes=10.40.0.254/24", "--ha-vlan", "99", "--ha-role", "primary")
	if code != 0 {
		t.Fatalf("rc %d\n%s\n%s", code, out, errb)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "gateway.yml"))
	for _, want := range []string{"ha:\n  enabled: true\n  role: primary", "kind: vlan\n    vlan: 99", "kubernetes:\n      - 10.40.0.254/24"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("lacks %q:\n%s", want, b)
		}
	}
	if code, _, _ := run(t, "migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/lanvlan.xml", "--ha-zone-vip", "kubernetes"); code == 0 {
		t.Error("--ha-zone-vip without = must be refused")
	}
	if code, _, _ := run(t, "migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/lanvlan.xml", "--ha-role", "boss"); code == 0 {
		t.Error("--ha-role boss must be refused")
	}
}

// R-MIG-17: `dmzctl migrate check` exits 0 with nothing to act on, 1 with a row to act on, 2 when an input cannot be read or the live check
// is asked for without root.
func TestMigrateCheck_RMIG17_ExitStatus(t *testing.T) {
	in := "../../migrate/opnsense/testdata/pair.xml"
	b, err := os.ReadFile(in)
	if err != nil {
		t.Fatal(err)
	}
	res, err := opnsense.Convert(b, opnsense.Options{Source: "pair.xml"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "good.yml"), filepath.Join(dir, "bad.yml")
	if err := os.WriteFile(good, []byte(res.YAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte(strings.Replace(res.YAML, "ip: 10.20.0.50", "ip: 10.20.0.51", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	geteuid = func() int { return 1000 }
	t.Cleanup(func() { geteuid = os.Geteuid })
	for _, tc := range []struct {
		args      []string
		rc        int
		out, errs string
	}{
		{[]string{"-c", good, "migrate", "check", "--sense", in, "--no-live"}, 0, "RESULT   no differences (exit 0)", ""},
		{[]string{"-c", bad, "migrate", "check", "--sense", in, "--no-live"}, 1, "dhcp  reservation aa:bb:cc:00:00:01  sense: 10.20.0.50 printer | yml: 10.20.0.51 printer", ""},
		{[]string{"-c", good, "migrate", "check", "--sense", in}, 2, "", "needs root"},
		{[]string{"-c", good, "migrate", "check", "--sense", "missing.xml", "--no-live"}, 2, "", "missing.xml"},
		{[]string{"-c", filepath.Join(dir, "none.yml"), "migrate", "check", "--sense", in, "--no-live"}, 2, "", "none.yml"},
	} {
		rc, out, errs := runRoot(t, tc.args...)
		if rc != tc.rc || !strings.Contains(out, tc.out) || !strings.Contains(errs, tc.errs) {
			t.Errorf("%v: rc %d, want %d; out:\n%s\nerr: %s", tc.args, rc, tc.rc, out, errs)
		}
	}
}

// runRoot is run with the root's -c flag, as dmzctl has it.
func runRoot(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	c := cli.NewCtx("dmzctl")
	c.Stdout, c.Stderr = &out, &errb
	root := &cli.Spec{Name: "dmzctl", Flags: []*cli.Flag{{Names: []string{"-c", "--config"}, Dest: "config", Kind: cli.String, Metavar: "FILE"}}, Subs: []*cli.Spec{Spec()}}
	return cli.Execute(c, root, args), out.String(), errb.String()
}

// R-MIG-19, R-MIG-15, R-MIG-16: migrate opnsense prints every address beside the export's, marks the duplicates, and writes
// gateway-parallel.yml on the proposed own addresses beside the box in service.
func TestMigrateOPNsense_RMIG19_AddressListAndParallelFile(t *testing.T) {
	dir := t.TempDir()
	_, out, errb := run(t, "migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/nat-routes.xml", "--out", dir)
	for _, want := range []string{
		"addresses (gateway.yml replaces the *Sense box; gateway-parallel.yml runs beside it):",
		"zone lan0 10.20.0.0/24  10.20.0.2/24    10.20.0.2/24 (duplicate of the *Sense box)    10.20.0.3/24",
		"wan                     203.0.113.2/29  203.0.113.2/29 (duplicate of the *Sense box)  203.0.113.3/29",
		"firewall: 6 SNAT or port-forward rules on the *Sense WAN address 203.0.113.2 moved to 203.0.113.3", // 3 more since report-166 added a routed source and a host with two rules
		"dmzctl migrate check --sense",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s\n%s", want, out, errb)
		}
	}
	st, err := os.Stat(filepath.Join(dir, "gateway-parallel.yml"))
	if err != nil || st.Mode().Perm() != 0o640 {
		t.Fatalf("gateway-parallel.yml: %v %v", err, st)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "gateway-parallel.yml"))
	g, _ := os.ReadFile(filepath.Join(dir, "gateway.yml"))
	pd, err1 := config.Parse(b)
	gd, err2 := config.Parse(g)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if beside, _ := parallel.Beside(gd, pd); !beside {
		t.Errorf("gateway-parallel.yml is not beside gateway.yml")
	}
	if beside, _ := parallel.Beside(gd, gd); beside {
		t.Errorf("gateway.yml is beside itself")
	}
}

// R-MIG-13, R-MIG-3: a --name or --mac for a device the export does not have is refused and lists the export's devices; before, `--name ens18=wan`
// (this host's NIC on the left) changed nothing and said nothing (field, 2026-12-22).
func TestMigrateOPNsense_RMIG13_UnknownDeviceIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{"name the wrong way round", []string{"--name", "ens18=wan"}, []string{"--name ens18=wan", "not a device of this export", "vtnet0, vtnet1", "use --nic: --nic ens18=wan"}},
		{"mac for a missing device", []string{"--mac", "ens19=02:00:00:00:00:09"}, []string{"--mac ens19=02:00:00:00:00:09", "not a device of this export"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			code, out, errb := run(t, append([]string{"migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/lanvlan.xml", "--out", dir}, tc.args...)...)
			if code == 0 {
				t.Fatalf("accepted:\n%s", out)
			}
			for _, w := range tc.want {
				if !strings.Contains(errb, w) {
					t.Errorf("stderr lacks %q:\n%s", w, errb)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, "gateway.yml")); err == nil {
				t.Error("wrote gateway.yml although a flag was refused")
			}
		})
	}
}

// R-MIG-26: --nic NIC=ROLE binds this host's NICs by name, no MAC typed (owner, 2026-12-22: "I don't ever want to type in a mac"): the file
// holds `match: {name: ...}` for the WAN, the zone and the HA link and validates; VLANs on one trunk take the trunk's NIC once; unknown roles,
// two NICs for one port and one NIC for two ports are refused and nothing is written.
// R-MIG-27, report-180: a trunk given a NIC keeps that NIC's kernel name (the takeover renames nothing, so its VLANs and the session on one of them stay up),
// and --mgmt-vlan writes mgmt0, a VLAN on the LAN NIC, with the management address as a plain interface; a bad value writes nothing.
func TestMigrateOPNsense_RMIG27_TrunkKeepsItsNameAndTheManagementVLAN(t *testing.T) {
	dir := t.TempDir()
	code, out, errb := run(t, "migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/pair.xml", "--out", dir, "--node", "a",
		"--nic", "ens18=wan", "--nic", "ens19=lan", "--mgmt-vlan", "450=172.16.77.199/24")
	b, err := os.ReadFile(filepath.Join(dir, "gateway.yml")) // pair.xml's guest zone is a second HA zone, which does not validate yet: the file is written
	if err != nil {
		t.Fatalf("code %d, %v\n%s\n%s", code, err, out, errb)
	}
	for _, w := range []string{"- name: ens18\n  kind: ethernet\n  match:\n    name: ens18\n", "- name: wan0\n  kind: vlan\n  parent: ens18\n  id: 10\n",
		"- name: mgmt0\n  kind: vlan\n  parent: lan0\n  id: 450\n", "interfaces:\n- link: mgmt0\n  addresses:\n  - 172.16.77.199/24\n"} {
		if !strings.Contains(string(b), w) {
			t.Errorf("gateway.yml lacks %q:\n%s", w, b)
		}
	}
	if strings.Contains(string(b), "name: ix0") {
		t.Errorf("the trunk kept the *Sense device name:\n%s", b)
	}
	rep, _ := os.ReadFile(filepath.Join(dir, "migration-report.md"))
	if !strings.Contains(string(rep), "the takeover keeps your session on it (R-MIG-27)") || !strings.Contains(string(rep), "log in on the LAN address") {
		t.Errorf("the report does not explain mgmt0:\n%s", rep)
	}
	for _, bad := range []string{"450", "0=172.16.77.199/24", "4095=172.16.77.199/24", "450=172.16.77.0/24", "450=2001:db8::1/64", "450=nonsense"} {
		d := t.TempDir()
		if code, _, errb := run(t, "migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/pair.xml", "--out", d, "--mgmt-vlan", bad); code == 0 || !strings.Contains(errb, "--mgmt-vlan wants VLAN=ADDRESS/PREFIX") {
			t.Errorf("--mgmt-vlan %s: code %d, %q", bad, code, errb)
		}
	}
}

func TestMigrateOPNsense_RMIG26_NICsByRole(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		args     []string
		want     []string // in gateway.yml
		wantErr  string
	}{
		{"one NIC per role", "pair.xml", []string{"--node", "a", "--nic", "ens18=wan", "--nic", "ens19=lan", "--nic", "ens20=ha"},
			[]string{"name: ens19", "match:\n      name: ens20\n    name: ha0"}, ""},
		{"VLANs on one trunk", "lanvlan.xml", []string{"--nic", "ens18=wan", "--nic", "ens19=kubernetes"},
			[]string{"name: ens19"}, ""},
		{"an unknown role", "pair.xml", []string{"--nic", "ens18=dmz9"}, nil, `no role "dmz9" in this export; the roles are wan, lan, ha and`},
		{"one NIC for two ports", "pair.xml", []string{"--nic", "ens18=wan", "--nic", "ens18=lan"}, nil, "one NIC is one port"},
		{"two NICs for one trunk", "lanvlan.xml", []string{"--nic", "ens18=wan", "--nic", "ens19=kubernetes", "--nic", "ens20=lan"}, nil, "give them the same NIC"},
		{"one role, two NICs", "pair.xml", []string{"--nic", "ens18=wan", "--nic", "ens19=wan"}, nil, "one role, two NICs"},
		{"no MAC typed and no role", "pair.xml", []string{"--nic", "ens18"}, nil, "--nic wants NIC=ROLE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			code, out, errb := run(t, append([]string{"migrate", "opnsense", "--in", "../../migrate/opnsense/testdata/" + tc.in, "--out", dir}, tc.args...)...)
			if tc.wantErr != "" {
				if code == 0 || !strings.Contains(errb, tc.wantErr) {
					t.Fatalf("code %d, stderr %q", code, errb)
				}
				if _, err := os.Stat(filepath.Join(dir, "gateway.yml")); err == nil {
					t.Error("wrote gateway.yml although a flag was refused")
				}
				return
			}
			b, err := os.ReadFile(filepath.Join(dir, "gateway.yml"))
			if err != nil {
				t.Fatalf("%v\n%s\n%s", err, out, errb)
			}
			for _, w := range append(tc.want, "name: ens18") {
				if !strings.Contains(string(b), w) {
					t.Errorf("gateway.yml lacks %q:\n%s", w, b)
				}
			}
			if strings.Contains(string(b), "FILL-IN-MAC") && tc.name == "one NIC per role" {
				t.Errorf("a MAC placeholder is left:\n%s", b)
			}
		})
	}
}
