// SPDX-License-Identifier: GPL-2.0-only

package installerdialog

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/webbs"
)

var nics = []webbs.NIC{
	{Name: "enp1s0", MAC: "aa:bb:cc:00:00:01", Carrier: true},
	{Name: "enp2s0", MAC: "aa:bb:cc:00:00:02", Carrier: true},
	{Name: "enp3s0", MAC: "aa:bb:cc:00:00:03"},
	{Name: "enp4s0", MAC: "aa:bb:cc:00:00:04"},
}

func drive(t *testing.T, path string, lines ...string) (int, string, *bool) {
	t.Helper()
	if !strings.HasPrefix(path, "g") { // a short relative name keeps the lines under 80 columns
		t.Chdir(filepath.Dir(path))
		path = filepath.Base(path)
	}
	var out bytes.Buffer
	started := false
	d := &Dialog{In: bufio.NewReader(strings.NewReader(strings.Join(lines, "\n") + "\n")), Out: &out, NICs: nics, Path: path,
		WebbsOn: func() error { started = true; return nil }}
	rc := d.Run()
	return rc, out.String(), &started
}

// The answers of each shape, in the order of the questions; "" takes the default.
var shapes = map[string][]string{
	"standalone": {"1", "fw1", "1", "", "2", "", "", "203.0.113.2/29", "203.0.113.1", "", "", "", "", "", "", "yes", "yes"},
	"vip-ha": {"2", "fw1", "", "enp1s0", "", "enp2s0", "", "", "", "enp3s0", "203.0.113.2/29", "203.0.113.1", "9.9.9.9", "10.10.0.1/24", "", "", "",
		"203.0.113.3/29", "10.10.0.254/24", "", "", "", "", "yes", "yes"},
	"shared-ha": {"3", "fw2", "secondary", "1", "", "2", "", "", "", "3", "", "10.20.0.2/24", "", "", "", "10.20.0.1/24", "10.20.0.3", "", "", "", "", "yes", "yes"},
	"bonds-vlans": {"2", "fw1", "primary", "1", "4", "2", "3", "10", "vlan", "99", "203.0.113.2/29", "203.0.113.1", "", "10.10.0.1/24", "no",
		"203.0.113.3/29", "10.10.0.254/24", "", "", "", "yes", "yes", "yes"},
}

// R-WEB-60: each shape produces a document that validates, with the api service, written to --out.
func TestDialog_RWEB60_EachShapeWritesAValidDocument(t *testing.T) {
	for name, script := range shapes {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "gateway.yml")
			rc, out, _ := drive(t, path, script...)
			if rc != 0 {
				t.Fatalf("rc %d\n%s", rc, out)
			}
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if msgs := webbs.Validate(b); len(msgs) > 0 {
				t.Fatalf("does not validate: %v\n%s", msgs, b)
			}
			if !strings.Contains(string(b), "- api") {
				t.Errorf("the document lacks the api service:\n%s", b)
			}
			wantHA := name != "standalone"
			if strings.Contains(string(b), "\nha:") != wantHA {
				t.Errorf("ha block mismatch for %s:\n%s", name, b)
			}
			if name == "bonds-vlans" && (!strings.Contains(string(b), "kind: bond") || !strings.Contains(string(b), "link: v99")) {
				t.Errorf("bond and VLAN HA link missing:\n%s", b)
			}
			if !strings.Contains(out, "dmzd serve --listen") {
				t.Errorf("no listen-address note:\n%s", out)
			}
		})
	}
}

// R-WEB-60: the dialog and the page cannot disagree: the document is what webbs.Draft builds from the same form.
func TestDialog_RWEB60_DocumentIsThePagesDraft(t *testing.T) {
	d := &Dialog{NICs: nics, ans: map[string]string{"style": webbs.Standalone, "hostname": "fw1", "wan": nics[0].MAC, "wan2": "none", "lan": nics[1].MAC, "lan2": "none",
		"lanvlan": "0", "wanaddr": "203.0.113.2/29", "wangw": "203.0.113.1", "wandns": "none", "lanaddr": "10.10.0.1/24", "dhcp": "no", "api": "yes"}}
	want, msgs, err := webbs.Draft(d.form())
	if err != nil || len(msgs) > 0 {
		t.Fatalf("%v %v", err, msgs)
	}
	path := filepath.Join(t.TempDir(), "g.yml")
	script := []string{"1", "fw1", "1", "", "2", "", "", "203.0.113.2/29", "203.0.113.1", "", "10.10.0.1/24", "no", "yes", "yes", "no"}
	if rc, out, _ := drive(t, path, script...); rc != 0 {
		t.Fatalf("%d\n%s", rc, out)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, want) {
		t.Errorf("dialog and page builder differ:\n%s\n---\n%s", got, want)
	}
}

func TestDialog_RWEB60_BackStatusQuit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "g.yml")
	// answer style 3, go back, answer 1, status, then quit
	rc, out, _ := drive(t, path, "3", "back", "back", "1", "fw1", "status", "quit")
	if rc == 0 {
		t.Error("quit returned 0")
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("quit wrote a file")
	}
	if !strings.Contains(out, "This is the first question") || !strings.Contains(out, "style") || !strings.Contains(out, "standalone") || !strings.Contains(out, "fw1") {
		t.Errorf("back or status missing:\n%s", out)
	}
	// back re-asks the previous question: the style can be changed after the host name was given
	rc, out, _ = drive(t, path, "1", "fw1", "back", "back", "quit")
	if rc == 0 || strings.Count(out, "Device style") < 2 {
		t.Errorf("back did not return to the style (%d):\n%s", rc, out)
	}
}

func TestDialog_RWEB60_BadInputReasks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "g.yml")
	_, out, _ := drive(t, path, "9", "1", "bad name", "fw1", "enp9s0", "1", "enp1s0", "none", "enp1s0", "2", "none", "5000", "0", "dhcp", "10.0.0.5", "quit")
	for _, want := range []string{`"9" is not 1, 2 or 3`, `"bad name" is not a host name`, `"enp9s0" is not a number`, "already the wan NIC", `"5000" is not a VLAN id`} {
		if !strings.Contains(out, want) {
			t.Errorf("no message %q:\n%s", want, out)
		}
	}
	// a static address that is not a CIDR is refused, dhcp is refused for a VIP pair
	_, out, _ = drive(t, path, "2", "fw1", "primary", "1", "none", "2", "none", "0", "nic", "3", "dhcp", "203.0.113.2", "quit")
	if !strings.Contains(out, "needs a static WAN address") || !strings.Contains(out, "is not an IPv4 address with a prefix length") {
		t.Errorf("address checks:\n%s", out)
	}
	// a VLAN HA link on an untagged LAN is refused with a reason, never written
	rc, out, _ := drive(t, path, append(shapes["bonds-vlans"][:7:7], "0", "vlan", "99", "203.0.113.2/29", "203.0.113.1", "", "10.10.0.1/24", "no",
		"203.0.113.3/29", "10.10.0.254/24", "", "", "", "no", "yes", "quit")...)
	if _, err := os.Stat(path); err == nil || !strings.Contains(out, "needs the LAN to carry VLANs") {
		t.Errorf("rc %d, VLAN HA on an untagged LAN:\n%s", rc, out)
	}
}

// R-WEB-60: plain ASCII, 80 columns, a visible prompt that names back, status and quit at every question, never a secret.
func TestDialog_RWEB60_PlainAscii80ColumnsPromptsAndNoSecrets(t *testing.T) {
	for name, script := range shapes {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "g.yml")
			_, out, _ := drive(t, path, script...)
			prompts := 0
			for _, l := range strings.Split(out, "\n") {
				if len(l) > 80 {
					t.Errorf("line over 80 columns (%d): %q", len(l), l)
				}
				for _, r := range l {
					if r > 126 || (r < 32 && r != '\t') || r == 0x1b {
						t.Fatalf("not plain ASCII: %q", l)
					}
				}
				if strings.HasPrefix(l, "  You can type:") {
					prompts++
					if strings.Contains(l, "yes, no") && !strings.Contains(l, "back") && strings.Contains(l, "Start webbs") {
						continue
					}
				}
			}
			if prompts < 10 {
				t.Errorf("only %d prompts:\n%s", prompts, out)
			}
			// every question prompt (not the last offers) names back, status and quit
			for _, blk := range strings.Split(out, "> ") {
				for _, l := range strings.Split(blk, "\n") {
					if strings.HasPrefix(l, "  You can type:") && strings.Contains(l, "yes or no") && !(strings.Contains(l, "back") && strings.Contains(l, "status") && strings.Contains(l, "quit")) {
						t.Errorf("a prompt lacks back, status or quit: %q", l)
					}
				}
			}
			for _, bad := range []string{"passphrase", "token", "psk"} {
				if strings.Contains(strings.ToLower(out), bad) {
					t.Errorf("the dialog mentions %q:\n%s", bad, out)
				}
			}
		})
	}
}

func TestDialog_RWEB60_OffersWebbsModeAndKeepsAFileUnlessReplaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "g.yml")
	script := append(append([]string{}, shapes["standalone"]...), "yes")
	rc, out, started := drive(t, path, script...)
	if rc != 0 || !*started || !strings.Contains(out, "webbs mode is on") {
		t.Fatalf("rc %d started %v\n%s", rc, *started, out)
	}
	// a second run onto the same file asks before it replaces it; "no" keeps the file
	before, _ := os.ReadFile(path)
	script2 := append(append([]string{}, shapes["standalone"][:15]...), "yes", "no")
	script2[1] = "other"
	rc, out, _ = drive(t, path, script2...)
	after, _ := os.ReadFile(path)
	if rc == 0 || !bytes.Equal(before, after) || !strings.Contains(out, "exists. Replace it?") {
		t.Errorf("rc %d, file changed or not asked:\n%s", rc, out)
	}
	// input ending at a question writes nothing
	rc, _, _ = drive(t, filepath.Join(t.TempDir(), "x.yml"), "1", "fw1")
	if rc == 0 {
		t.Error("end of input returned 0")
	}
}

func TestDialog_RWEB60_NoPhysicalNIC(t *testing.T) {
	var out bytes.Buffer
	d := &Dialog{In: bufio.NewReader(strings.NewReader("")), Out: &out, Path: "x"}
	if d.Run() == 0 || !strings.Contains(out.String(), "no physical network interface") {
		t.Errorf("%s", out.String())
	}
	if s := Spec(); s.Name != "dialog" || s.Run == nil {
		t.Errorf("spec %+v", s)
	}
}
