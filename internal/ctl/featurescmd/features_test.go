// SPDX-License-Identifier: GPL-2.0-only

package featurescmd

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/features"
)

// R-AI-7: `dmzctl features FILE` prints the states and the suggestions; --json prints the report; a bad file fails.
func TestFeaturesCmd_RAI7(t *testing.T) {
	file := filepath.Join("..", "..", "..", "reference", "examples", "gateway-standalone.yml")
	for _, tc := range []struct {
		args []string
		rc   int
		must string
	}{
		{[]string{file}, 0, "Suggestions:"},
		{[]string{file, "--json"}, 0, `"suggestions"`},
		{[]string{"/nonexistent/gateway.yml"}, 1, ""},
	} {
		var out, errb bytes.Buffer
		c := &cli.Ctx{Prog: "dmzctl", Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(""), Env: func(string) string { return "" }}
		rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"features"}, tc.args...))
		if rc != tc.rc || !strings.Contains(out.String(), tc.must) {
			t.Fatalf("%v: rc %d out %q err %q", tc.args, rc, out.String(), errb.String())
		}
		if tc.must == `"suggestions"` {
			var r features.Report
			if err := json.Unmarshal(out.Bytes(), &r); err != nil || len(r.Features) == 0 {
				t.Fatalf("json: %v", err)
			}
		}
	}
}
