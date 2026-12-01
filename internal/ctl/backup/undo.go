// SPDX-License-Identifier: GPL-2.0-only

package backup

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

func init() { cli.Register(UndoSpec()) }

// UndoSpec is `dmzctl undo` (R-CLI-92, Q-CLI-19): the one way back. It rolls back the change that waits now; with nothing waiting it goes back to the
// last good (confirmed) restore point, under the same "Keep this change?" question as `change`; `undo list` and `undo to POINT` name the points.
func UndoSpec() *cli.Spec {
	return &cli.Spec{
		Name: "undo", Root: cli.RootYes,
		Help: "undo the change that waits, or go back to the last good state",
		Desc: "dmzctl undo [--yes]: with a change waiting for its keep, roll it back now (the rollback window of `dmzctl change`).\n" +
			"With nothing waiting, go back to the newest confirmed restore point: it shows what changes, asks, applies it under the rollback window and\n" +
			"asks \"Keep this change?\" (as `dmzctl restore --last-good`).\n" +
			"dmzctl undo list: the restore points, newest first. dmzctl undo to POINT: go back to that one. Secrets are never in a point (R-CLI-55).\n",
		Flags: []*cli.Flag{{Names: []string{"--yes"}, Dest: "yes", Kind: cli.Bool, Help: "do not ask for confirmation"}},
		Subs: []*cli.Spec{
			{Name: "list", Root: cli.RootYes, Help: "list the restore points: name, time, reason", Run: runList},
			{Name: "to", Root: cli.RootYes, Help: "go back to a restore point",
				Flags: []*cli.Flag{{Names: []string{"--yes"}, Dest: "yes", Kind: cli.Bool, Help: "do not ask for confirmation"}},
				Args:  []*cli.Arg{{Name: "point", N: cli.One, Help: "the name from `dmzctl undo list`"}},
				Run:   runRestoreKeep},
		},
		Run: runUndo,
	}
}

func runUndo(c *cli.Ctx, a *cli.Args) int {
	if rc, pending := cli.RollbackPending(c); pending {
		return rc
	}
	return runRestoreWith(c, a, true, "", true)
}

func runRestoreKeep(c *cli.Ctx, a *cli.Args) int {
	return runRestoreWith(c, a, false, a.Str("point"), true)
}
