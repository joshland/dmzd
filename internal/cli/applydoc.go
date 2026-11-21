// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"fmt"
	"os"
)

// ApplyDocument puts doc in place as the node's gateway.yml and applies it (R-CLI-56). Through the daemon the apply waits for its confirm (the rollback
// window, R-APPLY-52) and the daemon saves the document at the confirm, so a rolled-back restore leaves the file as it was. In-process the file is
// written first and the old content is written back when the apply fails.
func ApplyDocument(c *Ctx, doc []byte, o ApplyOpts) int {
	path := c.ConfigPath(nil)
	if o.Daemon {
		if d := viaDaemon(c, path, o); d != nil {
			return ApplyThroughDaemon(c, d, string(doc), true, o)
		}
	}
	o.Daemon = false
	old, oerr := os.ReadFile(path)
	if err := os.WriteFile(path, doc, 0o640); err != nil {
		return c.Fail(err)
	}
	rc := ApplyConfig(c, path, o)
	if rc != 0 && oerr == nil {
		if err := os.WriteFile(path, old, 0o640); err != nil {
			fmt.Fprintf(c.Stderr, "%s: could not put the previous %s back: %v\n", c.Prog, path, err)
		}
	}
	return rc
}
