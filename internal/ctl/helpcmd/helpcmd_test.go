// SPDX-License-Identifier: GPL-2.0-only

package helpcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/applied"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/backup"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/bootstrap"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/doctor"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/host"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/secret"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/webbs"
)

// plannedCommands are named in the texts but not registered yet. Each shrinks the list when it is built (remove the entry in the same commit).
var plannedCommands = map[string]string{
	"unmanage":  "R-CLI-57",
	"emergency": "R-CLI-58",
}

func run(t *testing.T, root string, argv ...string) (string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	c := cli.NewCtx("dmzctl")
	c.Stdout, c.Stderr = &out, &errb
	c.Env = func(k string) string {
		if k == "DMZ_ROOT" {
			return root
		}
		return ""
	}
	code := cli.Execute(c, cli.Root("dmzctl"), argv)
	return out.String() + errb.String(), code
}

var cmdRe = regexp.MustCompile(`dmzctl ((?:[a-z][a-z-]*)(?: [a-z][a-z-]*)*)`)

// namedCommands returns the command paths a text names ("dmzctl host takeover ..." -> [host takeover]).
func namedCommands(text string) [][]string {
	var out [][]string
	for _, m := range cmdRe.FindAllStringSubmatch(text, -1) {
		out = append(out, strings.Fields(m[1]))
	}
	return out
}

// resolve walks words down the tree; it returns the matched depth and the last spec.
func resolve(root *cli.Spec, words []string) (int, *cli.Spec) {
	cur, n := root, 0
	for _, w := range words {
		var next *cli.Spec
		for _, s := range cur.Subs {
			if s.Name == w {
				next = s
			}
		}
		if next == nil {
			break
		}
		cur, n = next, n+1
	}
	return n, cur
}

func TestHelp_RCLI59_NamedCommandsAreReal(t *testing.T) {
	root := cli.Root("dmzctl")
	texts := map[string]string{"motd": Motd(false, &webbsMode{Webbs: "w", Pairing: "p", Active: true}, "")}
	for n, s := range Topics() {
		texts["help "+n] = s
	}
	if len(texts) != 4 {
		t.Fatalf("want 3 topics and the motd, got %d texts", len(texts))
	}
	for name, text := range texts {
		for _, words := range namedCommands(text) {
			if words[0] == "help" && len(words) > 1 { // "dmzctl help dr": a topic, not a subcommand
				if _, ok := Topic(words[1]); !ok {
					t.Errorf("%s: help topic %q does not exist", name, words[1])
				}
				continue
			}
			if _, planned := plannedCommands[words[0]]; planned {
				continue
			}
			depth, spec := resolve(root, words)
			if depth == 0 {
				t.Errorf("%s: %q is not a dmzctl command", name, strings.Join(words, " "))
				continue
			}
			// a group with sub-commands and no Run of its own: the next plain word must be one of them
			if len(spec.Subs) > 0 && spec.Run == nil && depth < len(words) {
				t.Errorf("%s: %q is not a sub-command of dmzctl %s", name, strings.Join(words, " "), spec.Name)
			}
		}
	}
}

func TestHelp_RCLI59_TopicsAndList(t *testing.T) {
	out, code := run(t, "", "help")
	if code != 0 {
		t.Fatalf("help: %d %s", code, out)
	}
	for _, n := range []string{"bootstrap", "dr", "emergency"} {
		if !strings.Contains(out, n) {
			t.Errorf("list lacks %q: %s", n, out)
		}
		topic, code := run(t, "", "help", n)
		if code != 0 || len(topic) < 400 {
			t.Errorf("help %s: code %d, %d bytes", n, code, len(topic))
		}
	}
	if _, code := run(t, "", "help", "nope"); code == 0 {
		t.Error("an unknown topic must fail")
	}
}

func TestMotd_RCLI60_Lines(t *testing.T) {
	d := t.TempDir()
	out, code := run(t, d, "motd")
	if code != 0 {
		t.Fatal(code)
	}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) < 4 || len(lines) > 9 {
		t.Errorf("about eight lines wanted, got %d:\n%s", len(lines), out)
	}
	for _, l := range lines {
		if len(l) > 80 {
			t.Errorf("line over 80 columns: %q", l)
		}
		for _, r := range l {
			if r > 126 || (r < 32 && r != '\t') {
				t.Errorf("not plain ASCII: %q", l)
			}
		}
	}
	for _, want := range []string{"dmzctl installer enable", "dmzctl host adopt", "dmzctl emergency listen-on", "dmzctl help"} {
		if !strings.Contains(out, want) {
			t.Errorf("motd lacks %q:\n%s", want, out)
		}
	}
	// configured: the bootstrap line goes, the emergency and dr lines stay
	cfg := filepath.Join(d, "etc/dmz/gateway.yml")
	_ = os.MkdirAll(filepath.Dir(cfg), 0o755)
	_ = os.WriteFile(cfg, []byte("a: 1\n"), 0o644)
	_ = applied.Write(cfg, filepath.Join(d, applied.File), time.Now())
	out, _ = run(t, d, "motd")
	if strings.Contains(out, "host adopt") || strings.Contains(out, "installer enable") || !strings.Contains(out, "emergency") || !strings.Contains(out, "help dr") {
		t.Errorf("configured motd wrong:\n%s", out)
	}
}

func TestMotd_RCLI60_WebbsAndPairingCodesAreSeparateLines(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "run/dmz/webbs-mode")
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	cases := []struct {
		name, body    string
		webbs, pairer bool
	}{
		{"absent", "", false, false},
		{"garbage", "{{{", false, false},
		{"both", `{"webbs_code":"W-1234","pairing_code":"P-9876","pairing":true}`, true, true},
		{"pairing off", `{"webbs_code":"W-1234","pairing_code":"P-9876","pairing":false}`, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(p)
			if tc.body != "" {
				_ = os.WriteFile(p, []byte(tc.body), 0o644)
			}
			out, _ := run(t, d, "motd")
			var wl, pl string
			for _, l := range strings.Split(out, "\n") {
				if strings.Contains(l, "W-1234") {
					wl = l
				}
				if strings.Contains(l, "P-9876") {
					pl = l
				}
			}
			if (wl != "") != tc.webbs || (pl != "") != tc.pairer {
				t.Fatalf("webbs line %q, pairing line %q:\n%s", wl, pl, out)
			}
			if wl != "" && wl == pl {
				t.Error("the two codes share a line")
			}
		})
	}
}

func TestMotd_RCLI61_DriftWarning(t *testing.T) {
	d := t.TempDir()
	cfg := filepath.Join(d, "etc/dmz/gateway.yml")
	_ = os.MkdirAll(filepath.Dir(cfg), 0o755)
	_ = os.WriteFile(cfg, []byte("a: 1\n"), 0o644)
	out, _ := run(t, d, "motd")
	if !strings.Contains(out, "never applied") {
		t.Errorf("never-applied not said:\n%s", out)
	}
	if err := applied.Write(cfg, filepath.Join(d, applied.File), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(cfg, time.Now().Add(-2*time.Hour), time.Now().Add(-2*time.Hour))
	if out, _ = run(t, d, "motd"); strings.Contains(out, "WARNING") {
		t.Errorf("untouched config warned:\n%s", out)
	}
	_ = os.WriteFile(cfg, []byte("a: 2\n"), 0o644)
	out, code := run(t, d, "motd")
	if code != 0 || !strings.Contains(out, "WARNING") || !strings.Contains(out, "dmzctl apply --check") {
		t.Errorf("drift not announced (code %d):\n%s", code, out)
	}
	for _, l := range strings.Split(out, "\n") {
		if len(l) > 80 {
			t.Errorf("line over 80 columns: %q", l)
		}
	}
}

// R-CLI-61: the login message words the drift for a Terraform-managed box (marker present) and not otherwise.
func TestMotd_RCLI61_ManagedBoxDriftWording(t *testing.T) {
	for _, marker := range []bool{false, true} {
		d := t.TempDir()
		cfg := filepath.Join(d, "etc/dmz/gateway.yml")
		_ = os.MkdirAll(filepath.Dir(cfg), 0o755)
		_ = os.WriteFile(cfg, []byte("a: 1\n"), 0o644)
		if err := applied.Write(cfg, filepath.Join(d, applied.File), time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(cfg, time.Now().Add(-2*time.Hour), time.Now().Add(-2*time.Hour))
		_ = os.WriteFile(cfg, []byte("a: 2\n"), 0o644)
		if marker {
			mp := filepath.Join(d, "var/lib/dmz/managed")
			_ = os.MkdirAll(filepath.Dir(mp), 0o755)
			_ = os.WriteFile(mp, []byte(`{"by":"terraform","since":"2026-11-01T00:00:00Z"}`), 0o644)
		}
		out, code := run(t, d, "motd")
		flat := strings.Join(strings.Fields(out), " ")
		if code != 0 {
			t.Errorf("code %d", code)
		}
		if marker {
			if !strings.Contains(flat, "the configuration was changed by hand on") || !strings.Contains(flat, "this box is Terraform-managed, so the next apply will overwrite it: change it in Terraform, or release the box with dmzctl unmanage") || strings.Contains(flat, "dmzctl apply") {
				t.Errorf("managed wording:\n%s", out)
			}
		} else if !strings.Contains(flat, "dmzctl apply --check") || strings.Contains(flat, "Terraform") {
			t.Errorf("default wording:\n%s", out)
		}
	}
}

// R-HA-59: a held node says so on the console, also with no configuration (a node beside the old pair before its takeover).
func TestMotd_RHA59_SaysHeld(t *testing.T) {
	d := t.TempDir()
	if out, _ := run(t, d, "motd"); strings.Contains(out, "HELD") {
		t.Fatalf("no hold file, yet:\n%s", out)
	}
	p := filepath.Join(d, "var/lib/dmz/ha/hold")
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	_ = os.WriteFile(p, []byte("1\n"), 0o644)
	out, _ := run(t, d, "motd")
	if !strings.Contains(out, "HELD: this node brings up no shared address") || !strings.Contains(out, "dmzctl ha hold off") {
		t.Errorf("motd:\n%s", out)
	}
	for _, l := range strings.Split(out, "\n") {
		if len(l) > 80 {
			t.Errorf("line over 80 columns: %q", l)
		}
	}
}
