// SPDX-License-Identifier: GPL-2.0-only

package packaging

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestSecretDirs_RSEC41_HADirTraversableByNetworkd: report-80. A tmpfiles `d` line resets the mode and owner of an existing directory at every boot
// (systemd-tmpfiles-setup runs before networkd) and at every package transaction (pacman's tmpfiles hook), so a `d /etc/dmz/ha 0700 root root` line locked
// systemd-networkd (user systemd-network) out of /etc/dmz/ha/wgha0.key at the next reboot. /etc/dmz/ha is 0750 root:systemd-network in every package;
// the other secret directories stay 0700 root.
func TestSecretDirs_RSEC41_HADirTraversableByNetworkd(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	tmp := read("arch/dmzd.tmpfiles")
	lines := map[string]string{}
	for _, l := range strings.Split(tmp, "\n") {
		if f := strings.Fields(l); len(f) >= 5 && f[0] == "d" {
			lines[f[1]] = strings.Join(f[2:5], " ")
		}
	}
	want := map[string]string{"/etc/dmz/ha": "0750 root systemd-network", "/etc/dmz/he": "0700 root root", "/etc/dmz/peer": "0700 root root",
		"/etc/dmz/ospf": "0700 root root", "/etc/dmz/ddns": "0700 root root", "/etc/dmz/ipsec": "0700 root root"}
	for d, w := range want {
		if lines[d] != w {
			t.Errorf("tmpfiles %s: %q, want %q", d, lines[d], w)
		}
	}
	checks := []struct {
		file string
		re   string
	}{
		{"arch/PKGBUILD", `install -dm750 "\$pkgdir/etc/dmz/ha"`},
		{"debian/rules", `install -d -m750 \$\(D\)/etc/dmz/ha\n`},
		{"rpm/dmzd.spec", `install -d -m750 %\{buildroot\}/etc/dmz/ha\n`},
		{"rpm/dmzd.spec", `%dir %attr\(0750,root,systemd-network\) /etc/dmz/ha\n`},
	}
	for _, c := range checks {
		if !regexp.MustCompile(c.re).MatchString(read(c.file)) {
			t.Errorf("%s does not make /etc/dmz/ha 0750 (%s)", c.file, c.re)
		}
	}
	for _, f := range []string{"arch/PKGBUILD", "debian/rules", "rpm/dmzd.spec"} {
		if regexp.MustCompile(`(?m)^.*(-dm700|-m700|0700,root,root\)).*/etc/dmz/ha[" \n]`).MatchString(read(f)) {
			t.Errorf("%s still makes /etc/dmz/ha 0700", f)
		}
	}
}
