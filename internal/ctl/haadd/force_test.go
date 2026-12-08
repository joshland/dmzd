// SPDX-License-Identifier: GPL-2.0-only

package haadd

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// stateAnswer is the part of the second box's answer that stateScript gives; node is the old node.yml text ("" for none).
func stateAnswer(node string, present ...string) string {
	has := map[string]bool{}
	for _, p := range present {
		has[p] = true
	}
	pr := func(k string) string {
		if has[k] {
			return "present\n"
		}
		return ""
	}
	sec := "##nodefile\n" + pr("node") + "##nodetext\n" + base64.StdEncoding.EncodeToString([]byte(node)) + "\n##dmzdfile\n" + pr("dmzd") +
		"##hasecrets\n"
	if has["secret"] {
		sec += "vrrp.secret\n"
	}
	return sec + "##hapin\n" + pr("pin") + "##hakey\n" + pr("key") + "##seal\n" + pr("seal")
}

func factsWith(t *testing.T, now int64, gateway bool, state string) Facts {
	t.Helper()
	out := fmt.Sprintf(sampleFacts, now)
	if gateway {
		out = strings.Replace(out, "##gateway\n", "##gateway\npresent\n", 1)
	}
	out = strings.Replace(out, "##end\n", state+"##end\n", 1)
	f, err := parseFacts(out)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// R-CLI-76. TestFacts_RCLI76_TwoFileLayoutAndPairState: each combination of node.yml, dmzd.yml, the legacy gateway.yml, pair secrets, pin and seal
// is found on the second box, and judged with and without --force: old files are a FAIL without --force and a WARN with it; secrets, pins and a seal
// are a FAIL either way.
func TestFacts_RCLI76_TwoFileLayoutAndPairState(t *testing.T) {
	now := int64(1_800_000_000)
	oldNode := "## a comment line that starts with two hashes\nhostname: fw-old\nha:\n  role: secondary\n"
	for _, tc := range []struct {
		name         string
		present      []string
		node         string
		gateway      bool
		force        bool
		wantFail     string
		wantWarn     string
		wantNoFailOf string
	}{
		{"fresh", nil, "", false, false, "", "", "not a fresh box"},
		{"node.yml", []string{"node"}, oldNode, false, false, "/etc/dmz/node.yml exist(s)", "", ""},
		{"node.yml forced", []string{"node"}, oldNode, false, true, "", `hostname "fw-old", role "secondary"`, "fresh"},
		{"dmzd.yml", []string{"dmzd"}, "", false, false, "/etc/dmz/dmzd.yml exist(s)", "", ""},
		{"both forced, node.yml unparsable", []string{"node", "dmzd"}, "this: is: not yaml: [", false, true, "", "/etc/dmz/node.yml, /etc/dmz/dmzd.yml will be replaced", "fresh"},
		{"legacy", nil, "", true, false, "/etc/dmz/gateway.yml exist(s)", "", ""},
		{"all three forced", []string{"node", "dmzd"}, oldNode, true, true, "", "/etc/dmz/node.yml, /etc/dmz/dmzd.yml, /etc/dmz/gateway.yml (its node.yml says", "fresh"},
		{"secret forced", []string{"secret"}, "", false, true, "/etc/dmz/ha (vrrp.secret)", "", ""},
		{"pin forced", []string{"node", "pin"}, oldNode, false, true, "peer.json: --force does not replace pair secrets or pins; that needs a separate explicit step (`dmzctl ha peer recover`", "", ""},
		{"pair key", []string{"key"}, "", false, false, "pair.key", "", ""},
		{"sealed", []string{"seal"}, "", false, true, "run dmzctl ha seal off there first", "", ""},
	} {
		f := factsWith(t, now, tc.gateway, stateAnswer(tc.node, tc.present...))
		var fails, warns []string
		for _, l := range preChecks(f, "x86_64", now, tc.force) {
			switch l.Level {
			case Fail:
				fails = append(fails, l.Text)
			case Warn:
				warns = append(warns, l.Text)
			}
		}
		fs, ws := strings.Join(fails, "\n"), strings.Join(warns, "\n")
		if tc.wantFail == "" && fs != "" || tc.wantFail != "" && !strings.Contains(fs, tc.wantFail) {
			t.Errorf("%s: fails %q, want %q", tc.name, fs, tc.wantFail)
		}
		if tc.wantWarn != "" && !strings.Contains(ws, tc.wantWarn) {
			t.Errorf("%s: warns %q, want %q", tc.name, ws, tc.wantWarn)
		}
		if tc.wantNoFailOf != "" && strings.Contains(fs, tc.wantNoFailOf) {
			t.Errorf("%s: fails %q", tc.name, fs)
		}
	}
}

func mustSections(t *testing.T, s string) map[string]string {
	t.Helper()
	m, err := sections(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// R-CLI-112. TestForce_RCLI112_BackupBeforeReplace: with --force every old configuration file on the second box is copied to
// /var/lib/dmz/backup before anything is installed and the paths are printed; a secret, a pin or a seal that only the sudo read sees refuses first.
func TestForce_RCLI112_BackupBeforeReplace(t *testing.T) {
	for _, tc := range []struct {
		name    string
		force   bool
		state   string   // the answer of the sudo read
		before  []string // what the first read saw
		wantErr string
		wantCmd []string // fragments of the backup command; none when no backup runs
		wantOut string
	}{
		{"fresh box, no backup", true, stateAnswer(""), nil, "", nil, ""},
		{"forced, two files", true, stateAnswer("hostname: x\n", "node", "dmzd"), []string{"node", "dmzd"}, "",
			[]string{"install -m 0600 /etc/dmz/node.yml /var/lib/dmz/backup/dmz-node.yml.", "install -m 0600 /etc/dmz/dmzd.yml /var/lib/dmz/backup/dmz-dmzd.yml.", "chmod 0700 /var/lib/dmz/backup"},
			"/var/lib/dmz/backup/dmz-node.yml."},
		{"not forced, nothing is backed up (preChecks already refused)", false, stateAnswer("", "node"), []string{"node"}, "", nil, ""},
		{"forced, secret only root could see", true, stateAnswer("", "node", "secret"), []string{"node"}, "not ready", nil, "separate explicit step"},
		{"forced, pin", true, stateAnswer("", "pin"), nil, "not ready", nil, "peer.json"},
		{"forced, sealed", true, stateAnswer("", "seal"), nil, "not ready", nil, "ha seal off"},
	} {
		ev := &event{}
		var seen []string
		x, _, out := pairEnv(t, ev, func(cmd string, _ []byte) (string, error) {
			seen = append(seen, cmd)
			if strings.Contains(cmd, "##seal") {
				return tc.state + "##end\n", nil
			}
			return "", nil
		})
		var f Facts
		f.readState(mustSections(t, stateAnswer("", tc.before...)+"##end\n"))
		x.facts = f
		err := x.forceBackup(tc.force)
		if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: err %v", tc.name, err)
		}
		var backup string
		for _, s := range seen {
			if strings.Contains(s, "/var/lib/dmz/backup") {
				backup = s
			}
		}
		if (backup != "") != (tc.wantCmd != nil) {
			t.Errorf("%s: backup command %q", tc.name, backup)
		}
		for _, w := range tc.wantCmd {
			if !strings.Contains(backup, w) {
				t.Errorf("%s: backup %q lacks %q", tc.name, backup, w)
			}
		}
		if !strings.Contains(out.String(), tc.wantOut) {
			t.Errorf("%s: output %q lacks %q", tc.name, out, tc.wantOut)
		}
	}
}

// R-CLI-112. TestForce_RCLI112_BackupNamesFollowBootstrap: the copy is <dir>-<name>.<UTC time>, one per file, mode 0600 in a 0700 directory.
func TestForce_RCLI112_BackupNamesFollowBootstrap(t *testing.T) {
	cmd, paths := backupCommand([]string{"/etc/dmz/node.yml", "/etc/dmz/gateway.yml"}, "20261208T101500Z")
	if len(paths) != 2 || paths[0] != "/var/lib/dmz/backup/dmz-node.yml.20261208T101500Z" || paths[1] != "/var/lib/dmz/backup/dmz-gateway.yml.20261208T101500Z" {
		t.Errorf("paths %v", paths)
	}
	if !strings.Contains(cmd, "install -m 0600 /etc/dmz/gateway.yml "+paths[1]) || !strings.HasPrefix(cmd, "mkdir -p /var/lib/dmz/backup && chmod 0700") {
		t.Errorf("command %q", cmd)
	}
}

// R-CLI-76, R-CLI-112. TestPlan_RCLI76_SaysWhetherForceIsNeeded: the read-only plan lists the old files and says `ha add --force` will be needed.
func TestPlan_RCLI76_SaysWhetherForceIsNeeded(t *testing.T) {
	now := int64(1_800_000_000)
	for _, tc := range []struct {
		name    string
		present []string
		want    []string
		not     string
	}{
		{"fresh", nil, []string{"no dmzd configuration on the second box yet"}, "--force"},
		{"old pair files", []string{"node", "dmzd"}, []string{"FAIL /etc/dmz/node.yml, /etc/dmz/dmzd.yml exist(s)", "`ha add --force` will be needed", "(R-CLI-112)"}, ""},
		{"pin", []string{"pin"}, []string{"FAIL the second box already holds the peer pin"}, "--force` will be needed"},
	} {
		x := &adder{c: &cli.Ctx{Now: func() time.Time { return time.Unix(now, 0) }}, facts: factsWith(t, now, false, stateAnswer("", tc.present...)), local: map[string]NIC{}}
		var b strings.Builder
		x.planFacts(&b, "192.0.2.50")
		for _, w := range tc.want {
			if !strings.Contains(b.String(), w) {
				t.Errorf("%s: plan lacks %q:\n%s", tc.name, w, b.String())
			}
		}
		if tc.not != "" && strings.Contains(b.String(), tc.not) {
			t.Errorf("%s: plan has %q", tc.name, tc.not)
		}
	}
}
