// SPDX-License-Identifier: GPL-2.0-only

package cfgfmtcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

const messy = "# my box\nbase: &b {mtu: 1500, name: lan0}\nlan:\n  - <<: *b\n    dns: {enabled: yes}\n"

func runCmd(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	c := cli.NewCtx("dmzctl")
	c.Stdout, c.Stderr = &out, &errb
	code := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, args)
	return code, out.String(), errb.String()
}

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "gateway.yml")
	if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestFmtCmd_RCFG56_ShowsAndDoesNotWrite: without --write the report and the diff are printed, nothing is touched, and the exit is 0.
func TestFmtCmd_RCFG56_ShowsAndDoesNotWrite(t *testing.T) {
	in := write(t, messy)
	code, out, errs := runCmd(t, "fmt", in)
	if code != 0 || errs != "" {
		t.Fatalf("code %d, stderr %q", code, errs)
	}
	for _, w := range []string{"alias", "merge", "bool", "-  - <<: *b", "+  - mtu: 1500", "not written"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
	if b, _ := os.ReadFile(in); string(b) != messy {
		t.Error("the file changed without --write")
	}
}

// TestFmtCmd_RCFG56_CheckExitCode: --check exits 1 for a file that would change, 0 for one in the standard shape, and prints nothing.
func TestFmtCmd_RCFG56_CheckExitCode(t *testing.T) {
	if code, out, _ := runCmd(t, "fmt", "--check", write(t, messy)); code != 1 || out != "" {
		t.Errorf("messy: code %d, out %q", code, out)
	}
	if code, out, _ := runCmd(t, "fmt", "--check", write(t, "wan:\n  name: wan0\n")); code != 0 || out != "" {
		t.Errorf("clean: code %d, out %q", code, out)
	}
}

// TestFmtCmd_RCFG56_WriteKeepsABackupAndTheMeaning: --write replaces the file atomically with the old one kept as .bak, keeps the mode, and the new file loads to
// the value the old one means; a second run says it is already in shape.
func TestFmtCmd_RCFG56_WriteKeepsABackupAndTheMeaning(t *testing.T) {
	in := write(t, messy)
	want, err := config.ParseExpanding([]byte(messy))
	if err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runCmd(t, "fmt", "--write", in); code != 0 {
		t.Fatalf("code %d, stderr %q", code, errs)
	}
	if bak, _ := os.ReadFile(in + ".bak"); string(bak) != messy {
		t.Errorf("backup: %q", bak)
	}
	got, _ := os.ReadFile(in)
	if v, err := config.Parse(got); err != nil || !reflect.DeepEqual(v, want) {
		t.Errorf("the new file does not mean the same: %v\n%s", err, got)
	}
	if !strings.Contains(string(got), "# my box") {
		t.Error("the comment was lost")
	}
	if st, _ := os.Stat(in); st.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
	if code, out, _ := runCmd(t, "fmt", in); code != 0 || !strings.Contains(out, "already in the standard shape") {
		t.Errorf("second run: code %d, out %q", code, out)
	}
}

// TestFmtCmd_RCFG56_RefusesABrokenFile: a file that does not load is an error and is not touched.
func TestFmtCmd_RCFG56_RefusesABrokenFile(t *testing.T) {
	in := write(t, "a: [1, 2\n")
	if code, _, errs := runCmd(t, "fmt", "--write", in); code == 0 || !strings.Contains(errs, "does not load") {
		t.Errorf("code %d, stderr %q", code, errs)
	}
	if _, err := os.Stat(in + ".bak"); !os.IsNotExist(err) {
		t.Error("a refused file must not get a backup")
	}
}
