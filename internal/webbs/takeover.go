// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"fmt"
	"io"
	"strings"
)

// OfferTakeover is the step after the placement of gateway.yml (R-WEB-33, Q-WEB-2): the initial takeover of the machine, which is `dmzctl bootstrap` (it checks
// the host, validates the file, makes the secrets, takes over the network under a dead-man timer and, for a pair, prints the token the other node joins with).
// It asks first and says what a takeover does to a network connection; "no" runs nothing and says how to do it later. run is given the argument vector.
func OfferTakeover(ask func(string) (string, bool), run func(argv []string) error, out io.Writer) error {
	fmt.Fprintln(out, "The takeover changes this machine's network; an ssh or other remote session may stop answering while it does.")
	fmt.Fprintln(out, "The way back: from the console run  sudo dmzctl host confirm  (or wait out the window: the old setup rolls back by itself).")
	q := "Take this machine over now (sudo dmzctl bootstrap)? It shows its plan and asks again. The network is handed to dmzd under a dead-man timer: if you are connected over the network and it fails, or you do not confirm in time, the old setup comes back. [y/N] "
	a, ok := ask(q)
	if v := strings.ToLower(strings.TrimSpace(a)); !ok || (v != "y" && v != "yes") {
		fmt.Fprintln(out, "Not taken over. Later: sudo dmzctl bootstrap   (docs/install/BOOTSTRAP.md)")
		return nil
	}
	if err := run([]string{"sudo", "dmzctl", "bootstrap"}); err != nil {
		return fmt.Errorf("dmzctl bootstrap: %w", err)
	}
	fmt.Fprintln(out, "Taken over under a dead-man timer: if the machine is reachable and right, confirm with  sudo dmzctl host confirm  before the window ends, or it rolls back.")
	return nil
}
