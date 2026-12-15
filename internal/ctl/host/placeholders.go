// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"fmt"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/nicbind"
	"git.ashbyte.com/Firewallers/dmzd/internal/restorepoint"
	"git.ashbyte.com/Firewallers/dmzd/internal/webbs"
)

// bindPlaceholders is the takeover's first step for a document made on a workstation (Q-WEB-13 1A, R-CLI-52): every device name placeholder
// (`match: {name: ens18}`) is bound to that NIC's MAC and the configuration is written back, with a restore point, before anything else runs. A name
// that is no NIC of this box refuses the takeover with nothing changed. ok is false when the caller must return code.
func bindPlaceholders(c *cli.Ctx, path string, cfg *config.Map) (code int, ok bool) {
	has := false
	for _, s := range nicbind.Slots(cfg) {
		if nicbind.Placeholder(s) != "" {
			has = true
		}
	}
	if !has {
		return 0, true
	}
	found, _ := webbs.ListNICs(c.RP("/sys/class/net"))
	var nics []nicbind.NIC
	for _, n := range found {
		nics = append(nics, nicbind.NIC{Name: n.Name, MAC: n.MAC})
	}
	bound, err := nicbind.Resolve(cfg, nics)
	if err != nil {
		return c.Failf("the takeover was not started, nothing was changed: %v", err), false
	}
	text, err := cli.Dump(cfg)
	if err != nil {
		return c.Fail(err), false
	}
	restorepoint.Safe(c.Root(), "takeover-bind", c.Now(), c.Stderr, restorepoint.Options{}) // R-CLI-55
	if err := config.WriteFile(path, []byte(text), 0o644, config.WriteOpts{NodeWritable: true}); err != nil {
		return c.Failf("cannot write %s: %s", path, cli.ErrText(err)), false
	}
	for _, b := range bound {
		fmt.Fprintf(c.Stdout, "bound %s\n", b)
	}
	return 0, true
}
