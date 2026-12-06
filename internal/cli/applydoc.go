// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// ApplyDocument puts doc in place as the node's gateway.yml and applies it (R-CLI-56). Through the daemon the apply waits for its confirm (the rollback
// window, R-APPLY-52) and the daemon saves the document at the confirm, so a rolled-back restore leaves the file as it was. In-process the file is
// written first and the old content is written back when the apply fails.
func ApplyDocument(c *Ctx, doc []byte, o ApplyOpts) int {
	path := c.ConfigPath(nil)
	// R-CFG-60: the daemon and the write below never change node.yml, so a caller that may change it (ha add, restore) has it written first and put
	// back when the apply fails.
	if o.NodeWritable && config.SplitLayout(path) {
		np := filepath.Join(filepath.Dir(path), config.NodeFile)
		oldNode, nerr := os.ReadFile(np)
		node, _, serr := config.Split(doc)
		if serr != nil {
			return c.Fail(serr)
		}
		if nerr == nil && !bytes.Equal(oldNode, node) {
			if err := config.AtomicWrite(np, node, 0o640); err != nil {
				return c.Fail(err)
			}
			o.NodeWritable = false
			rc := ApplyDocument(c, doc, o)
			if rc != 0 {
				if err := config.AtomicWrite(np, oldNode, 0o640); err != nil {
					fmt.Fprintf(c.Stderr, "%s: could not put the previous %s back: %v\n", c.Prog, np, err)
				}
			}
			return rc
		}
	}
	o.NodeWritable = false // handled above: the daemon's save at the confirm is asked to leave node.yml alone
	if o.Daemon {
		d, derr := viaDaemon(c, path, o)
		if derr != nil {
			return c.Fail(derr)
		}
		if d != nil {
			return ApplyThroughDaemon(c, d, string(doc), true, o)
		}
	}
	o.Daemon = false
	old, oerr := config.ReadFile(path)                                             // R-CFG-59: the merged document
	if err := config.WriteFile(path, doc, 0o640, config.WriteOpts{}); err != nil { // R-CFG-58: an apply never writes node.yml
		return c.Fail(err)
	}
	rc := ApplyConfig(c, path, o)
	if rc != 0 && oerr == nil {
		if err := config.WriteFile(path, old, 0o640, config.WriteOpts{}); err != nil {
			fmt.Fprintf(c.Stderr, "%s: could not put the previous %s back: %v\n", c.Prog, path, err)
		}
	}
	return rc
}
