// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// R-WEB-28: a configuration defect is tagged, and every tag the code prints is in docs/admin/config-defects/README.md (CD-1 has its write-up too).
func TestConfigDefects_AreDocumented(t *testing.T) {
	src, err := os.ReadFile("linkdiag.go")
	if err != nil {
		t.Fatal(err)
	}
	idx, err := os.ReadFile("../../docs/admin/config-defects/README.md")
	if err != nil {
		t.Fatal(err)
	}
	tags := map[string]bool{}
	for _, m := range regexp.MustCompile(`CD-\d+`).FindAllString(string(src), -1) {
		tags[m] = true
	}
	if len(tags) < 4 {
		t.Fatalf("expected the tags CD-1..CD-4 in linkdiag.go, found %v", tags)
	}
	for tag := range tags {
		if !strings.Contains(string(idx), "| "+tag+" |") {
			t.Errorf("%s is printed by the code and has no row in docs/admin/config-defects/README.md", tag)
		}
	}
	if _, err := os.Stat(filepath.Join("../../docs/admin/config-defects", "CD-1.md")); err != nil {
		t.Errorf("CD-1 has no write-up: %v", err)
	}
}

// R-WEB-28: each cause carries its tag in the text; "still checking" is not a defect and has none.
func TestLinkDiag_RWEB28_CarriesItsTag(t *testing.T) {
	up := map[string]string{"flags": "0x1003", "carrier": "1"}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range up {
			m[a] = b
		}
		m[k] = v
		return m
	}
	for _, tc := range []struct {
		files map[string]string
		tag   string
	}{
		{with("flags", "0x1002"), "CD-3"},
		{with("carrier", "0"), "CD-4"},
		{with("proc/ens19/disable_ipv6", "1"), "CD-2"},
		{with("proc/ens19/addr_gen_mode", "1"), "CD-1"},
		{up, ""},
	} {
		sysnet, proc := fakeSys(t, "ens19", tc.files)
		d := diagnoseLink(sysnet, proc, "ens19")
		if d.Tag != tc.tag {
			t.Errorf("tag = %q, want %q (%s)", d.Tag, tc.tag, d.Cause)
		}
		if tc.tag != "" && !strings.Contains(d.Error(), "["+tc.tag+"]") {
			t.Errorf("the text does not show the tag: %s", d.Error())
		}
	}
}

// R-WEB-28: --fix runs only the fixed forms of command, as sudo, with the interface name a name; every command the diagnosis offers passes.
func TestFix_RWEB28_OnlyTheAllowedCommandsRun(t *testing.T) {
	for _, ok := range []string{
		"sudo ip link set ens19 up",
		"sudo sysctl -w net.ipv6.conf.ens19.disable_ipv6=0",
		"sudo sysctl -w net.ipv6.conf.all.disable_ipv6=0",
		"sudo sysctl -w net.ipv6.conf.ens19.addr_gen_mode=0",
		"sudo sysctl -w net.ipv6.conf.ens19.disable_ipv6=1",
	} {
		if argv, good := fixArgv(ok); !good || argv[0] != "sudo" {
			t.Errorf("%q should be allowed, got %v %v", ok, argv, good)
		}
	}
	for _, bad := range []string{
		"ip link set ens19 up",
		"sudo ip link set ens19 down",
		"sudo ip link set ens19 up; reboot",
		"sudo ip link set ../x up",
		"sudo ip link set en s19 up",
		"sudo ip link set ens19 up extra",
		"sudo sysctl -w net.ipv4.ip_forward=0",
		"sudo sysctl -w net.ipv6.conf.ens19.disable_ipv6=9",
		"sudo sysctl -w net.ipv6.conf.ens19.disable_ipv6=0 && id",
		"sudo sysctl -w net.ipv6.conf.ens19.accept_ra=0",
		"sudo rm -rf /",
		"sudo -u root id",
		"",
	} {
		if _, good := fixArgv(bad); good {
			t.Errorf("%q must not be allowed", bad)
		}
	}
	for _, files := range []map[string]string{
		{"flags": "0x1002"}, {"flags": "0x1003", "proc/ens19/disable_ipv6": "1"}, {"flags": "0x1003", "proc/all/disable_ipv6": "1", "proc/ens19/disable_ipv6": "0"},
		{"flags": "0x1003", "proc/ens19/addr_gen_mode": "1"},
	} {
		sysnet, proc := fakeSys(t, "ens19", files)
		d := diagnoseLink(sysnet, proc, "ens19")
		if len(d.Fix) == 0 {
			t.Fatalf("no fix for %v", files)
		}
		for _, c := range d.Fix {
			if _, good := fixArgv(c); !good {
				t.Errorf("the diagnosis offers %q, which the allow-list refuses", c)
			}
		}
	}
}

// R-WEB-28: the fix is asked for, then run in order, and stops at the first failure; "no" runs nothing.
func TestFix_RWEB28_AsksThenRuns(t *testing.T) {
	cmds := []string{"sudo sysctl -w net.ipv6.conf.ens19.addr_gen_mode=0", "sudo sysctl -w net.ipv6.conf.ens19.disable_ipv6=1", "sudo sysctl -w net.ipv6.conf.ens19.disable_ipv6=0"}
	for _, tc := range []struct {
		name    string
		answer  string
		failAt  int // index of the command that fails, -1 none
		wantRun int
		wantRan bool
		wantErr bool
	}{
		{"yes", "y", -1, 3, true, false},
		{"Yes spelled out", "YES", -1, 3, true, false},
		{"no", "n", -1, 0, false, false},
		{"empty is no", "", -1, 0, false, false},
		{"stops at the failure", "y", 1, 2, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ran [][]string
			var sb strings.Builder
			ask := func(string) (string, bool) { return tc.answer, true }
			run := func(argv []string) error {
				ran = append(ran, argv)
				if len(ran)-1 == tc.failAt {
					return errors.New("sudo: a password is required")
				}
				return nil
			}
			did, err := RunFix(cmds, ask, run, &sb)
			if len(ran) != tc.wantRun || did != tc.wantRan || (err != nil) != tc.wantErr {
				t.Errorf("ran %d (want %d), did %v (want %v), err %v", len(ran), tc.wantRun, did, tc.wantRan, err)
			}
			for _, c := range cmds {
				if !strings.Contains(sb.String(), c) {
					t.Errorf("the commands were not shown before asking: missing %q", c)
				}
			}
		})
	}
	// a command that is not on the allow-list is refused before anything is run
	var ran int
	_, err := RunFix([]string{"sudo rm -rf /"}, func(string) (string, bool) { return "y", true }, func([]string) error { ran++; return nil }, &strings.Builder{})
	if err == nil || ran != 0 {
		t.Errorf("an unlisted command ran (%d) or was not refused: %v", ran, err)
	}
}

// R-WEB-28: the pairing error keeps the diagnoses, so that the console can offer the fix.
func TestPair_RWEB28_StartErrorKeepsTheDiagnosis(t *testing.T) {
	sysnet, proc := fakeSys(t, "ens19", map[string]string{"flags": "0x1002"})
	oldS, oldP := sysNetDir, procIPv6Dir
	sysNetDir, procIPv6Dir = sysnet, proc
	defer func() { sysNetDir, procIPv6Dir = oldS, oldP }()
	s, err := New(Options{Listen: "127.0.0.1:8444", OutDir: t.TempDir(), StateDir: t.TempDir(), PairIfaces: []string{"ens19"}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Pairing().Start(t.Context())
	var np *PairNotOffered
	if !errors.As(err, &np) || len(np.Diags) != 1 || np.Diags[0].Tag != "CD-3" {
		t.Fatalf("error %v, diags %+v", err, np)
	}
	if !strings.Contains(err.Error(), "pairing is not offered") || !strings.Contains(err.Error(), "ens19") {
		t.Errorf("text: %v", err)
	}
	if got := FixCommands(err); len(got) != 1 || got[0] != "sudo ip link set ens19 up" {
		t.Errorf("FixCommands = %q", got)
	}
}

// R-WEB-28: the start-up display is sectioned and says what to do: the page, the codes, and a pairing line that is ON with the code, or OFF with the cause, the tag, the commands and how to run them.
func TestReady_RWEB28_Display(t *testing.T) {
	base := ReadyInfo{Version: "1.40.31", Addr: "10.76.2.34:8444", Network: true, Fingerprint: "1f38aa", LoginCode: "7sgc7k8f"}
	on := base
	on.PairOn, on.PairCode = true, "kevsm2y8"
	out := RenderReady(on)
	for _, want := range []string{"dmzd-webbs 1.40.31", "Web page", "https://10.76.2.34:8444/", "Login code", "7sgc7k8f", "Certificate", "1f38aa", "Pairing", "ON", "kevsm2y8", "pair"} {
		if !strings.Contains(out, want) {
			t.Errorf("ON display lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ssh -L") {
		t.Errorf("a network listen needs no ssh forward:\n%s", out)
	}
	off := base
	off.PairErr = &PairNotOffered{Diags: []*LinkDiag{{Iface: "ens19", Tag: "CD-1", Cause: "address generation is off", Fix: []string{"sudo sysctl -w net.ipv6.conf.ens19.addr_gen_mode=0"}}}}
	out = RenderReady(off)
	for _, want := range []string{"OFF", "CD-1", "address generation is off", "sudo sysctl -w net.ipv6.conf.ens19.addr_gen_mode=0", "--fix", "docs/admin/config-defects/CD-1.md", "fix"} {
		if !strings.Contains(out, want) {
			t.Errorf("OFF display lacks %q:\n%s", want, out)
		}
	}
	off.FixFlag = true
	if out = RenderReady(off); !strings.Contains(out, "asked below") && !strings.Contains(out, "will ask") {
		t.Errorf("with --fix the display says it will ask:\n%s", out)
	}
	loop := base
	loop.Addr, loop.Network = "127.0.0.1:8444", false
	if out = RenderReady(loop); !strings.Contains(out, "ssh -L 8444:127.0.0.1:8444") {
		t.Errorf("loopback shows the ssh forward:\n%s", out)
	}
	off2 := base
	off2.PairErr = errors.New("something else")
	if out = RenderReady(off2); !strings.Contains(out, "something else") || strings.Contains(out, "--fix") {
		t.Errorf("an error with no fix offers none:\n%s", out)
	}
	off3 := base
	off3.NoPairing = true
	if out = RenderReady(off3); !strings.Contains(out, "OFF") || !strings.Contains(out, "--pair") {
		t.Errorf("no pairing configured says how to turn it on:\n%s", out)
	}
	named := on
	named.Nodes = []Peer{{Addr: "10.76.2.221:8445"}}
	named.NodeProblems = []string{"nohost: cannot resolve it"}
	out = RenderReady(named)
	if !strings.Contains(out, "10.76.2.221:8445") || !strings.Contains(out, "nohost: cannot resolve it") {
		t.Errorf("named peers and their problems are shown:\n%s", out)
	}
}
