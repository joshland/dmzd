// SPDX-License-Identifier: GPL-2.0-only

package golden

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// TestVPN_RVPN32_IPv6OutputPassesNftCheck: no example carries an IPv6 `remote_prefixes` entry (reference/examples is the owner's), so there is no IPv6
// VPN golden. The same renderer, run on gateway-vpn-policy with a dual-stack peer, produces the main ruleset and the namespace rulesets; `nft -c` accepts
// every one of them, and each carries the IPv6 form (src6 set, ip6 rules). R-VPN-32.
func TestVPN_RVPN32_IPv6OutputPassesNftCheck(t *testing.T) {
	if _, err := os.Stat("/usr/bin/nft"); err != nil {
		t.Skip("nft is not installed")
	}
	if !nftWorks(t) {
		t.Skip("nft -c cannot check a ruleset here (no privilege or no netfilter modules): the rig's apply checks it (R-APPLY-25)")
	}
	b, err := os.ReadFile(filepath.Join(refDir(), "examples", "gateway-vpn-policy.yml"))
	if err != nil {
		t.Fatal(err)
	}
	const old = "remote_prefixes: [192.168.60.0/24]"
	if !strings.Contains(string(b), old) {
		t.Fatalf("example lacks %q", old)
	}
	doc, err := config.Parse([]byte(strings.Replace(string(b), old, "remote_prefixes: [192.168.60.0/24, 2001:db8:60::/48]", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatal(errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	p := render.Render(m)
	var checked, v6 int
	for _, f := range p.Files {
		if f.Validate == "" || !strings.HasPrefix(f.Validate, "/usr/bin/nft") {
			continue
		}
		tmp := filepath.Join(t.TempDir(), filepath.Base(f.Path))
		if err := os.WriteFile(tmp, []byte(strings.ReplaceAll(f.Content, "@@HA_SECRET@@", "secret12")), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := runValidator(f.Validate, tmp); err != nil {
			t.Errorf("%s: %s: %v\n%s", f.Path, f.Validate, err, strings.TrimSpace(out))
		}
		checked++
		if strings.Contains(f.Content, "2001:db8:60::/48") && strings.Contains(f.Content, "ip6 ") {
			v6++
		}
	}
	if checked == 0 || v6 == 0 {
		t.Errorf("checked %d nft files, %d with the IPv6 network: the test is vacuous", checked, v6)
	}
}
