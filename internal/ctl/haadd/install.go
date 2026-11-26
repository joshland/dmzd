// SPDX-License-Identifier: GPL-2.0-only

package haadd

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// RegistryKey is the Forgejo registry's signing key (docs/install/INSTALL-ARCH.md step 1): the second box trusts it as this one does.
const RegistryKey = "22D333108EE6BE1EA7A4A4214480564A7CB251A9"

// pkgCache is pacman's package cache, where this node's installed packages normally still are.
const pkgCache = "/var/cache/pacman/pkg"

// pkg is one installed dmzd package of this node.
type pkg struct{ Name, Ver, File string }

// localPackages are this node's dmzd packages to mirror (not dmzd-webbs or dmzd-witness: a firewall node needs neither), with their cached files.
func localPackages(c *cli.Ctx) ([]pkg, error) {
	r := c.ExecRaw(15*time.Second, apply.Cmd{Argv: []string{"pacman", "-Q"}})
	if r.Err != nil {
		return nil, fmt.Errorf("pacman -Q: %v", r.Err)
	}
	var out []pkg
	for _, ln := range strings.Split(r.Stdout, "\n") {
		f := strings.Fields(ln)
		if len(f) != 2 || (f[0] != "dmzd" && !strings.HasPrefix(f[0], "dmzd-")) || f[0] == "dmzd-webbs" || f[0] == "dmzd-witness" {
			continue
		}
		p := pkg{Name: f[0], Ver: f[1]}
		if m, _ := filepath.Glob(c.RP(pkgCache + "/" + p.Name + "-" + p.Ver + "-*.pkg.tar.zst")); len(m) > 0 {
			sort.Strings(m)
			p.File = m[0]
		}
		out = append(out, p)
	}
	if len(out) == 0 || out[0].Name != "dmzd" && !hasPkg(out, "dmzd") {
		return nil, fmt.Errorf("dmzd is not installed from a package on this node (pacman -Q dmzd)")
	}
	return out, nil
}

func hasPkg(ps []pkg, name string) bool {
	for _, p := range ps {
		if p.Name == name {
			return true
		}
	}
	return false
}

// repoSections are the [dmzd...] sections of pacman.conf, as written.
func repoSections(conf string) string {
	var b strings.Builder
	in := false
	for _, ln := range strings.Split(conf, "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "[") {
			in = strings.HasPrefix(t, "[dmzd")
		}
		if in {
			b.WriteString(ln + "\n")
		}
	}
	return b.String()
}

// install puts this node's dmzd version on the second box (R-CLI-77): the repository and its key as here (so later upgrades come from the same
// place), a full upgrade of the fresh box, then this node's exact package files from its cache (or the repository when the cache lacks them).
func (x *adder) install() error {
	c := x.c
	ps, err := localPackages(c)
	if err != nil {
		return err
	}
	want := ""
	var names []string
	for _, p := range ps {
		names = append(names, p.Name+" "+p.Ver)
		if p.Name == "dmzd" {
			want = p.Ver
		}
	}
	if x.facts.Dmzd == want {
		x.say("  pass dmzd %s is already installed on the second box", want)
		return nil
	}
	if x.facts.Dmzd != "" {
		return fmt.Errorf("the second box has dmzd %s, this node %s: upgrade the older one first", x.facts.Dmzd, want)
	}
	x.say("\nThe second box needs dmzd. This adds this node's dmzd repository and its signing key there, upgrades the box (pacman -Syu)\nand installs %s.", strings.Join(names, ", "))
	if !x.ask("Install it?") {
		return fmt.Errorf("dmzd was not installed on the second box")
	}
	if key := c.ExecRaw(15*time.Second, apply.Cmd{Argv: []string{"pacman-key", "--export", RegistryKey}}); key.Err == nil && strings.Contains(key.Stdout, "BEGIN PGP") {
		if _, err := x.remote(60*time.Second, "pacman-key --add - && pacman-key --lsign-key "+RegistryKey, []byte(key.Stdout), true); err != nil {
			return fmt.Errorf("trusting the registry key on the second box: %v", err)
		}
	} else {
		x.say("  warn this node's keyring has no registry key %s: the second box will not verify later dmzd upgrades until you add it (INSTALL-ARCH.md step 1)", RegistryKey)
	}
	if conf, err := os.ReadFile(c.RP("/etc/pacman.conf")); err == nil {
		if sec := repoSections(string(conf)); sec != "" {
			if _, err := x.remote(30*time.Second, `grep -q '^\[dmzd' /etc/pacman.conf || cat >> /etc/pacman.conf`, []byte("\n"+sec), true); err != nil {
				return fmt.Errorf("adding the repository on the second box: %v", err)
			}
		}
	}
	if _, err := x.remote(30*time.Minute, "pacman -Syu --noconfirm", nil, true); err != nil {
		return fmt.Errorf("pacman -Syu on the second box: %v", err)
	}
	cached := true
	for _, p := range ps {
		if p.File == "" {
			cached = false
		}
	}
	if cached {
		for _, p := range ps {
			data, err := os.ReadFile(p.File)
			if err != nil {
				return err
			}
			if _, err := x.remote(10*time.Minute, "mkdir -p /var/cache/dmz-ha-add && cat > /var/cache/dmz-ha-add/"+filepath.Base(p.File), data, true); err != nil {
				return fmt.Errorf("copying %s: %v", filepath.Base(p.File), err)
			}
		}
		if _, err := x.remote(20*time.Minute, "pacman -U --noconfirm --needed /var/cache/dmz-ha-add/*.pkg.tar.zst; rc=$?; rm -rf /var/cache/dmz-ha-add; exit $rc", nil, true); err != nil {
			return fmt.Errorf("installing dmzd on the second box: %v", err)
		}
	} else {
		var only []string
		for _, p := range ps {
			only = append(only, p.Name)
		}
		x.say("  this node's package cache lacks a file: installing from the repository instead")
		if _, err := x.remote(20*time.Minute, "pacman -S --noconfirm --needed "+strings.Join(only, " "), nil, true); err != nil {
			return fmt.Errorf("installing dmzd on the second box: %v", err)
		}
	}
	out, err := x.remote(15*time.Second, "pacman -Q dmzd", nil, false)
	if err != nil {
		return err
	}
	if f := strings.Fields(out); len(f) != 2 || f[1] != want {
		return fmt.Errorf("the second box has %q, this node dmzd %s: the repository moved on; upgrade this node first (pacman -Syu)", strings.TrimSpace(out), want)
	}
	x.say("  pass dmzd %s installed on the second box", want)
	return nil
}
