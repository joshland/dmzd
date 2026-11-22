// SPDX-License-Identifier: GPL-2.0-only

package clicomplete

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"testing"
)

// R-CLI-69: every command-line program prints a bash script that parses (bash -n) and completes. The programs are built once and run for real.
func TestBinaries_RCLI69_ScriptsParseAndComplete(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	if testing.Short() {
		t.Skip("builds every program")
	}
	dir := t.TempDir()
	progs := []struct {
		name string
		args []string // the arguments that print the script
		sim  [][]string
		want []string // the first of the reply of the matching sim
	}{
		{"dmzctl", []string{"completion", "bash"}, [][]string{{"host", "ta"}, {"--"}}, []string{"takeover", "--config"}},
		{"dmz-setup", []string{"--completion", "bash"}, [][]string{{"--"}}, []string{"--dry-run"}},
		{"dmzd", []string{"completion", "bash"}, [][]string{{"se"}, {"serve", "--so"}, {"token", "--"}}, []string{"serve", "--socket", "--tokens"}},
		{"dmzd-webbs", []string{"completion", "bash"}, [][]string{{"te"}, {"log", "--"}, {"--"}}, []string{"terraform", "--n", "--listen"}},
		{"dmz-client", []string{"completion", "bash"}, [][]string{{"re"}, {"request", "--"}}, []string{"request", "--name"}},
		{"dmz-vpn", []string{"completion", "bash"}, [][]string{{"rel"}}, []string{"reload"}},
		{"dmz-mcp", []string{"completion", "bash"}, [][]string{{"comp"}}, []string{"completion"}},
		{"dmzd-witness", []string{"completion", "bash"}, [][]string{{"comp"}}, []string{"completion"}},
		{"dmz-ha-guard", []string{"completion", "bash"}, [][]string{{"--"}}, []string{"--help"}},
	}
	for _, p := range progs {
		t.Run(p.name, func(t *testing.T) {
			bin := filepath.Join(dir, p.name)
			if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/"+p.name).CombinedOutput(); err != nil {
				t.Fatalf("build: %v\n%s", err, out)
			}
			var out, errb bytes.Buffer
			cmd := exec.Command(bin, p.args...)
			cmd.Stdout, cmd.Stderr = &out, &errb
			if err := cmd.Run(); err != nil {
				t.Fatalf("%s %v: %v\n%s", p.name, p.args, err, errb.String())
			}
			script := out.String()
			if err := bashSyntax(t, script); err != nil {
				t.Fatal(err)
			}
			for i, words := range p.sim {
				for _, bc := range []bool{true, false} {
					got := sim(t, script, p.name, bc, words...)
					if !contains(got, p.want[i]) {
						t.Errorf("%v (bash-completion %v): %q missing in %v", words, bc, p.want[i], got)
					}
				}
			}
		})
	}
}
