// SPDX-License-Identifier: GPL-2.0-only

package host

import "git.ashbyte.com/Firewallers/dmzd/internal/apply"

func applyCmd(argv ...string) apply.Cmd { return apply.Cmd{Argv: argv} }
