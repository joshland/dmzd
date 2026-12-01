// SPDX-License-Identifier: GPL-2.0-only

package status

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// TestStatusLLDP_RLINK15_Lines: `dmzctl status lldp` runs networkctl lldp --json=short (nothing else), prints the neighbour lines with the dmzd links
// first, says plainly when there is nothing, and fails readably when networkctl fails or prints something else.
func TestStatusLLDP_RLINK15_Lines(t *testing.T) {
	fixture := func(name string) string {
		b, err := os.ReadFile("../../lldp/testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	tests := []struct {
		name    string
		example string // a config whose links order the lines; "" none
		answer  apply.Result
		code    int
		out     []string // substrings of stdout, in order
		errOut  string
	}{
		{"neighbours, no config", "", apply.Result{Stdout: fixture("networkctl-two-links.json")}, 0,
			[]string{"lan0     sw-a port 1", "lan0     00:aa:bb:cc:dd:02 port 7", "wan0     sw-core port Gi1/0/3 (GigabitEthernet1/0/3) caps bridge,router"}, ""},
		{"neighbours, dmzd links first", "gateway-bond-bridge.yml", apply.Result{Stdout: fixture("networkctl-one.json")}, 0,
			[]string{"sw-access.example.net port 02:00:00:00:00:09 (tap0) caps bridge"}, ""},
		{"none enabled", "", apply.Result{Stdout: fixture("networkctl-empty.json")}, 0,
			[]string{"LLDP is not enabled on any link (networkd LLDP= is off)"}, ""},
		{"networkctl fails", "", apply.Result{Code: 1, Stderr: "Failed to connect to bus", Err: nil}, 1, nil, "networkctl"},
		{"not json", "", apply.Result{Stdout: "hello"}, 1, nil, "networkctl lldp: lldp: not networkctl json"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := setup(t, tc.example)
			e.run.On(`^networkctl lldp --json=short$`, tc.answer)
			args := []string{"status", "lldp"}
			if tc.example != "" {
				args = append([]string{"-c", e.cfg}, args...)
			}
			if code := cli.Execute(e.c, cli.Root("dmzctl"), args); code != tc.code {
				t.Fatalf("exit %d, want %d; stdout %q stderr %q", code, tc.code, e.out.String(), e.errb.String())
			}
			rest := e.out.String()
			for _, s := range tc.out {
				i := strings.Index(rest, s)
				if i < 0 {
					t.Fatalf("stdout lacks %q (in order):\n%s", s, e.out.String())
				}
				rest = rest[i+len(s):]
			}
			if !strings.Contains(e.errb.String(), tc.errOut) {
				t.Errorf("stderr %q lacks %q", e.errb.String(), tc.errOut)
			}
			for _, l := range e.run.Log {
				if l != "networkctl lldp --json=short" && tc.example == "" {
					t.Errorf("unexpected command %q", l)
				}
			}
		})
	}
}
