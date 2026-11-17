// SPDX-License-Identifier: GPL-2.0-only

package routing

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// standalone is the reference standalone example as schema v2, with the given routing section appended.
func standalone(t *testing.T, routing string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", "gateway-standalone.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\nschema_version: 2\n" + routing
}

// run executes `dmzctl routing status` on a config with the given routing section, against a fake runner.
func run(t *testing.T, routing string, fake *apply.FakeRunner) (int, string, string) {
	t.Helper()
	root := t.TempDir()
	cfg := filepath.Join(root, "gateway.yml")
	if err := os.WriteFile(cfg, []byte(standalone(t, routing)), 0o644); err != nil {
		t.Fatal(err)
	}
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	vars := map[string]string{"DMZ_ROOT": root, "DMZ_CONFIG": cfg}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Env: func(k string) string { return vars[k] },
		Runner: fake, Now: time.Now, Ctx: context.Background()}
	rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, []string{"routing", "status"})
	return rc, out.String(), errb.String()
}

const ospfSection = `routing:
  ospf:
    enabled: true
    version: 2
    areas:
      - id: 0
        interfaces:
          - {name: lan0}
`

// TestRouting_RRTG4 covers `dmzctl routing status`: the OSPF neighbours and the route count through the runner, read-only (R-RTG-4).
func TestRouting_RRTG4(t *testing.T) {
	for _, tc := range []struct {
		name, routing string
		answers       map[string]apply.Result
		wantCmds      []string
		wantRC        int
		wantOut       string
		wantErr       string
	}{
		{
			name: "OSPF on: neighbours and route count", routing: ospfSection,
			answers: map[string]apply.Result{
				`^birdc show ospf neighbors$`: {Stdout: "dmz_ospf:\n10.10.0.2 Full lan0\n"},
				`^birdc show route count$`:    {Stdout: "12 of 12 routes for 12 networks\n"},
			},
			wantCmds: []string{"birdc show ospf neighbors", "birdc show route count"},
			wantOut:  "== OSPF neighbors\ndmz_ospf:\n10.10.0.2 Full lan0\n== route count\n12 of 12 routes for 12 networks\n",
		},
		{
			name: "BGP on: the sessions and the route count (R-RTG-5)", routing: "routing:\n  bgp: {enabled: true, asn: 64512, neighbors: [{name: core0, address: 10.10.0.2, asn: 64513}]}\n",
			answers: map[string]apply.Result{
				`^birdc show protocols "dmzbgp_\*"$`: {Stdout: "dmzbgp_core0 BGP up Established\n"},
				`^birdc show route count$`:           {Stdout: "5 of 5 routes\n"},
			},
			wantCmds: []string{`birdc show protocols "dmzbgp_*"`, "birdc show route count"},
			wantOut:  "== BGP sessions\ndmzbgp_core0 BGP up Established\n== route count\n5 of 5 routes\n",
		},
		{
			name: "OSPF off: only the route count", routing: "routing:\n  router_id: 10.10.0.1\n",
			answers:  map[string]apply.Result{`^birdc show route count$`: {Stdout: "3 of 3 routes\n"}},
			wantCmds: []string{"birdc show route count"},
			wantOut:  "== route count\n3 of 3 routes\n",
		},
		{
			name: "birdc fails: the error is reported", routing: ospfSection,
			answers:  map[string]apply.Result{`^birdc show ospf neighbors$`: {Code: 1, Stderr: "bird: Unable to open control socket\n"}},
			wantCmds: []string{"birdc show ospf neighbors"},
			wantRC:   1,
			wantOut:  "== OSPF neighbors\n",
			wantErr:  "birdc show ospf neighbors",
		},
		{
			name: "no routing section: refused, nothing run", routing: "",
			wantRC:  1,
			wantErr: "no routing section configured",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &apply.FakeRunner{}
			for pat, a := range tc.answers {
				fake.On(pat, a)
			}
			rc, out, errs := run(t, tc.routing, fake)
			if rc != tc.wantRC {
				t.Errorf("exit %d, want %d (stderr %q)", rc, tc.wantRC, errs)
			}
			if strings.Join(fake.Log, "; ") != strings.Join(tc.wantCmds, "; ") {
				t.Errorf("commands %q, want %q", fake.Log, tc.wantCmds)
			}
			if tc.wantOut != "" && out != tc.wantOut {
				t.Errorf("stdout %q, want %q", out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errs, tc.wantErr) {
				t.Errorf("stderr %q does not contain %q", errs, tc.wantErr)
			}
		})
	}
}
