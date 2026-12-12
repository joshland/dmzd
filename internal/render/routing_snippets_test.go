// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// TestSnippets_RRTG2_RoutingSnippetsParseInBird: every routing snippet of docs/snippets, appended to the example it is tested on in
// internal/validate (TestSnippets_RCFG63_AllValidate), renders a dmz-routing.conf that a real BIRD parses (R-RTG-2; the role file of R-RTG-8 and the OSPF key file
// put in place). Skips without bird.
func TestSnippets_RRTG2_RoutingSnippetsParseInBird(t *testing.T) {
	bin, err := exec.LookPath("bird")
	if err != nil {
		t.Skip("bird is not installed")
	}
	for _, tc := range []struct{ snippet, base, want string }{
		{"routing-ospf.yml", "gateway-ipsec.yml", "protocol ospf"},
		{"routing-filters.yml", "gateway-ipsec.yml", "dmzbgp_core0"},
		{"bgp-upstream.yml", "gateway-ipsec.yml", "multihop 2"},
		{"bgp-neighbor-accept.yml", "gateway-ipsec.yml", "dmzbgp_core0"},
		{"bgp-ha.yml", "gateway-ipsec-ha.yml", "dmzbgp_core0"},
	} {
		t.Run(tc.snippet, func(t *testing.T) {
			base, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", tc.base))
			if err != nil {
				t.Fatal(err)
			}
			snip, err := os.ReadFile(filepath.Join("..", "..", "docs", "snippets", tc.snippet))
			if err != nil {
				t.Fatal(err)
			}
			doc, err := config.Parse(append(append(base, '\n'), snip...))
			if err != nil {
				t.Fatal(err)
			}
			if errs := validate.Validate(doc); len(errs) > 0 {
				t.Fatalf("invalid: %v", errs)
			}
			m, err := model.Resolve(doc)
			if err != nil {
				t.Fatal(err)
			}
			p := Render(m)
			f := p.File(birdRouting)
			if f == nil {
				t.Fatal("no routing file")
			}
			if !strings.Contains(f.Content, tc.want) {
				t.Errorf("%q is not in the routing file:\n%s", tc.want, f.Content)
			}
			dir := t.TempDir()
			content := f.Content
			if r := p.File(birdRole); r != nil {
				role := filepath.Join(dir, "role.conf")
				if err := os.WriteFile(role, []byte(r.Content), 0o644); err != nil {
					t.Fatal(err)
				}
				content = strings.ReplaceAll(content, birdRole, role)
			}
			key := filepath.Join(dir, "lan0.key")
			if err := os.WriteFile(key, []byte("password \"secret\" { id 1; algorithm hmac sha256; };\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			content = strings.ReplaceAll(content, "/etc/dmz/ospf/lan0.key", key)
			inc := filepath.Join(dir, "dmz-routing.conf")
			if err := os.WriteFile(inc, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			conf := filepath.Join(dir, "bird.conf")
			main := "router id 10.10.0.1;\nprotocol device {}\nprotocol kernel { ipv4 { export all; }; }\ninclude \"" + inc + "\";\n"
			if err := os.WriteFile(conf, []byte(main), 0o644); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(bin, "-p", "-c", conf).CombinedOutput(); err != nil {
				t.Fatalf("bird -p: %v\n%s\n%s", err, out, content)
			}
		})
	}
}
