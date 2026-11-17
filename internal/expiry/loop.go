// SPDX-License-Identifier: GPL-2.0-only

package expiry

import (
	"context"
	"os/exec"
	"time"
)

// Loop is the daemon's side of R-CLI-38: at start and every interval it asks whether something is due and, if so, runs `<dmzctl> expire run`, which reverts it and
// prints one line per revert (the daemon's log is the record). run is a test seam; nil runs the real program.
func Loop(ctx context.Context, st *Store, dmzctl string, every time.Duration, now func() time.Time, run func(ctx context.Context, dmzctl string) ([]byte, error), logf func(string, ...any)) {
	if run == nil {
		run = func(ctx context.Context, bin string) ([]byte, error) {
			cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			return exec.CommandContext(cctx, bin, "expire", "run").CombinedOutput()
		}
	}
	tick := func() {
		if len(st.Due(now())) == 0 {
			return
		}
		out, err := run(ctx, dmzctl)
		if len(out) > 0 {
			logf("dmzd: expiry: %s", string(out))
		}
		if err != nil {
			logf("dmzd: expiry: %v (it stays pending and is tried again)", err)
		}
	}
	tick()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick()
		}
	}
}
