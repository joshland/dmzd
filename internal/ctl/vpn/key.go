// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"fmt"
	"os"
	"path/filepath"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func tunnelOrDie(c *cli.Ctx, m *model.Model, name string) (*model.Tunnel, int) {
	if t := m.Tunnel(name); t != nil {
		return t, 0
	}
	var n []string
	for _, t := range m.Tunnels() {
		n = append(n, t.Name)
	}
	return nil, c.Failf("unknown tunnel '%s' (have: %s)", name, orNone(n))
}

// R-CLI-32 `vpn key show-public`.
func runKeyShow(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		if t, rc := tunnelOrDie(c, m, a.Str("tunnel")); t == nil {
			return rc
		}
		p := wgKeyPath(c, a.Str("tunnel"), "public.key")
		key, err := readFirstLine(p)
		if err != nil {
			return c.Failf("no key at %s; run `dmzctl apply` first (the role creates it)", p)
		}
		c.Printf("%s\nfingerprint: %s\n", key, fp(key))
		return 0
	})
}

// R-CLI-32, R-VPN-31 `vpn key rotate`.
// R-SEC-22: rotate deletes private.key.prev once the new key is live (--keep-old keeps it)
func runKeyRotate(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		t, rc := tunnelOrDie(c, m, a.Str("tunnel"))
		if t == nil {
			return rc
		}
		if m.Ha != nil && !a.Bool("force") {
			return c.Failf("HA is enabled: both nodes must carry the same tunnel key. Rotate here with --force, then copy %s/ (private.key, public.key) to the other node and apply there, and tell every peer the new server public key.", t.KeyDir())
		}
		kd := filepath.Join(c.RP("/etc/dmz/wg"), t.Name)
		kg := wgKeyGen{c}
		priv, err := kg.GenKey()
		if err != nil {
			return c.Fail(err)
		}
		pub, err := kg.PubKey(priv)
		if err != nil {
			return c.Fail(err)
		}
		if err := os.MkdirAll(kd, 0o700); err != nil {
			return c.Failf("cannot write %s: %s", kd, errno(err))
		}
		old := filepath.Join(kd, "private.key")
		if _, err := os.Stat(old); err == nil {
			if err := os.Rename(old, old+".prev"); err != nil {
				return c.Failf("cannot write %s: %s", old, errno(err))
			}
		}
		if err := atomicWrite(old, priv+"\n", 0o600); err != nil {
			return c.Failf("cannot write %s: %s", old, errno(err))
		}
		if err := atomicWrite(filepath.Join(kd, "public.key"), pub+"\n", 0o644); err != nil {
			return c.Failf("cannot write %s: %s", filepath.Join(kd, "public.key"), errno(err))
		}
		ns := m.NsOf(t).Name
		c.Printf("new server key for %s: %s\nfingerprint: %s\n", t.Name, pub, fp(pub))
		fmt.Fprintln(c.Stderr, "every peer must be given the new server public key")
		if a.Bool("no-apply") {
			c.Printf("not applied (--no-apply); run `dmzctl apply --tags vpn`, then `systemctl reload-or-restart dmz-vpn@%s` to load the new key; delete %s.prev when the tunnel is up (it holds the old private key)\n", ns, old)
			return 0
		}
		if rc := cli.ApplyConfig(c, c.ConfigPath(a), cli.ApplyOpts{Tags: []string{"vpn"}, RecordPartial: true}); rc != 0 {
			return rc
		}
		// the key files are not part of the rendered plan, so the apply leaves the running tunnel on the old key (R-VPN-12)
		r := c.ExecRaw(0, apply.Cmd{Argv: []string{"systemctl", "reload-or-restart", "dmz-vpn@" + ns + ".service"}})
		if r.Err != nil {
			msg := r.Stderr
			if _, isExit := r.Err.(*cli.ExitError); !isExit {
				msg = r.Err.Error()
			}
			fmt.Fprintf(c.Stderr, "warning: could not reload dmz-vpn@%s: %s; the tunnel still uses the old key\n", ns, trim(msg))
			return 1
		}
		c.Printf("reloaded dmz-vpn@%s: %s now uses the new key\n", ns, t.Name)
		prev := old + ".prev"
		if _, err := os.Stat(prev); err == nil && !a.Bool("keep-old") { // SR-022
			_ = os.Remove(prev)
			c.Printf("removed %s\n", prev)
		}
		return 0
	})
}

func trim(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	return s
}
