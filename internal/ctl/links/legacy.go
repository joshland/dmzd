// SPDX-License-Identifier: GPL-2.0-only

package links

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// A links: in dmzd.yml (R-CLI-123, Q-CLI-28; Q-CFG-17 made links a node key in 2.5.31). It is either this box's own, from a split made before 2.5.31,
// or the other node's, from a dmzd.yml copied from it (SENSE-HA-TAKEOVER C1 copies the pair's dmzd.yml). Which one cannot be told from the file, so
// nothing moves it silently: the NICs it names are looked up on this box and `dmzctl links legacy --move` or `--discard` says which.

// macs is every MAC of the box's interfaces.
func (e *env) macs() map[string]bool {
	out := map[string]bool{}
	ds, _ := filepath.Glob(e.c.RP("/sys/class/net/*/address"))
	for _, d := range ds {
		if b, err := os.ReadFile(d); err == nil {
			out[strings.ToLower(strings.TrimSpace(string(b)))] = true
		}
	}
	return out
}

// legacyRows describes each link of dmzd.yml and reports whether every NIC it names is on this box.
func (e *env) legacyRows(main *config.Map) ([]string, bool) {
	macs := e.macs()
	here := func(mt *config.Map) (string, bool) {
		if n := str(get(mt, "name")); n != "" {
			_, err := os.Stat(e.c.RP("/sys/class/net/" + n))
			return "NIC " + n, err == nil
		}
		m := strings.ToLower(str(get(mt, "mac")))
		return "NIC " + m, macs[m]
	}
	all := true
	var rows []string
	for _, x := range anyList(get(main, "links")) {
		l, ok := x.(*config.Map)
		if !ok {
			continue
		}
		desc, ok := "", true
		switch kindOf(l) {
		case "vlan":
			desc = fmt.Sprintf("VLAN %v on %s", get(l, "id"), str(get(l, "parent")))
		case "ethernet":
			mt, _ := get(l, "match").(*config.Map)
			desc, ok = here(mt)
		default:
			var ms []string
			for _, m := range anyList(get(l, "members")) {
				if mm, isMap := m.(*config.Map); isMap {
					if mt, has := get(mm, "match").(*config.Map); has {
						d, h := here(mt)
						ok = ok && h
						ms = append(ms, strings.TrimPrefix(d, "NIC "))
						continue
					}
				}
				ms = append(ms, memberName(m))
			}
			desc = kindOf(l) + " of " + strings.Join(ms, ",")
		}
		mark := ""
		if !ok {
			mark = "   <- not on this box"
		}
		all = all && ok
		rows = append(rows, fmt.Sprintf("  %-8s %s%s", str(get(l, "name")), desc, mark))
	}
	return rows, all
}

// legacy is "" or the refusal for a dmzd.yml that holds links, with what they are and the one command that settles it.
func (e *env) legacy() string {
	main, err := e.loadMain()
	if err != nil || main == nil || get(main, "links") == nil {
		return ""
	}
	rows, all := e.legacyRows(main)
	rec := "dmzctl links legacy --move      they name this box's NICs: node.yml gets them, dmzd.yml loses them"
	alt := "dmzctl links legacy --discard   if they are another node's after all"
	if !all {
		rec = "dmzctl links legacy --discard   they name NICs this box does not have: another node's, most likely from a dmzd.yml copied from it"
		alt = "dmzctl links legacy --move      if they are this box's after all"
	}
	return fmt.Sprintf("%s holds links:, which belong in node.yml since 2.5.31 (Q-CFG-17):\n%s\nSettle it first (each keeps a .bak):\n  %s\n  %s",
		e.mainPath(), strings.Join(rows, "\n"), rec, alt)
}

// runLegacy is R-CLI-123.
func runLegacy(c *cli.Ctx, a *cli.Args) int {
	e := envOf(c, a)
	main, err := e.loadMain()
	if err != nil && !os.IsNotExist(err) {
		return c.Fail(err)
	}
	if main == nil || get(main, "links") == nil {
		c.Printf("%s holds no links: nothing to do\n", e.mainPath())
		return 0
	}
	move, discard := a.Bool("move"), a.Bool("discard")
	if move == discard {
		msg := e.legacy()
		if move {
			msg = "--move and --discard together make no sense\n" + msg
		}
		return c.Failf("%s", msg)
	}
	raw, err := os.ReadFile(e.mainPath())
	if err != nil {
		return c.Fail(err)
	}
	out, _, err := config.DropKey(raw, "links")
	if err != nil {
		return c.Fail(err)
	}
	if move {
		node, err := e.loadNode(true)
		if err != nil {
			return c.Fail(err)
		}
		if get(node, "links") != nil {
			return c.Failf("%s has links of its own: both cannot be in effect. `dmzctl links legacy --discard` removes dmzd.yml's", e.nodePath())
		}
		node.Set("links", get(main, "links"))
		if _, err := e.renderWith(node, out); err != nil { // beside dmzd.yml as it will be, without its links

			return c.Fail(err)
		}
		text, err := cli.Dump(node)
		if err != nil {
			return c.Fail(err)
		}
		if old, err := os.ReadFile(e.nodePath()); err == nil {
			if err := config.AtomicWrite(e.nodePath()+".bak", old, 0o600); err != nil {
				return c.Fail(err)
			}
		}
		if err := config.AtomicWrite(e.nodePath(), []byte(text), 0o644); err != nil {
			return c.Fail(err)
		}
		c.Printf("moved the links to %s\n", e.nodePath())
	}
	if err := config.AtomicWrite(e.mainPath()+".bak", raw, 0o600); err != nil {
		return c.Fail(err)
	}
	st, _ := os.Stat(e.mainPath())
	mode := os.FileMode(0o640)
	if st != nil {
		mode = st.Mode().Perm()
	}
	if err := config.AtomicWrite(e.mainPath(), out, mode); err != nil {
		return c.Fail(err)
	}
	c.Printf("removed links: from %s (the old file is %s.bak)\n", e.mainPath(), e.mainPath())
	if move {
		c.Println("nothing on the network changed: the same links, now in node.yml. `dmzctl links` lists them.")
	} else {
		c.Println("`dmzctl links` lists node.yml's own links; `dmzctl links add ...` adds this box's.")
	}
	return 0
}
