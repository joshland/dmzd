// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"encoding/json"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// runHistory prints the role changes notify.sh recorded (R-HA-29): newest last, the cause as the hook inferred it. The file lives in /run, so it
// is empty after a reboot; the event log (Q-LOG-1) is the durable home.
func runHistory(c *cli.Ctx, a *cli.Args) int {
	text, ok := ctlnet.ReadTrim(c, paths.HAHistoryFile)
	if !ok || text == "" {
		c.Println("no role change recorded since boot")
		return 0
	}
	if a.Bool("json") {
		c.Println(text)
		return 0
	}
	for _, l := range strings.Split(text, "\n") {
		var e struct {
			Ts    int64  `json:"ts"`
			Cause string `json:"cause"`
			F     string `json:"from"`
			T     string `json:"to"`
		}
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			c.Printf("? %s\n", l)
			continue
		}
		c.Printf("%s  %-7s -> %-7s  (%s)\n", time.Unix(e.Ts, 0).In(c.Now().Location()).Format("2006-01-02 15:04:05"), e.F, e.T, e.Cause)
	}
	return 0
}
