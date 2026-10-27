// SPDX-License-Identifier: GPL-2.0-only

package render_test

import "os"

func fullDiff() bool { return os.Getenv("DMZ_DIFF_FULL") != "" }
