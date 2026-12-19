// SPDX-License-Identifier: GPL-2.0-only

package status

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/mwansel"
)

// uplinksSpec is `dmzctl status uplinks` (R-MWAN-8): the multi-WAN members as the daemon's selector sees them.
func uplinksSpec() *cli.Spec {
	return &cli.Spec{Name: "uplinks", Root: cli.RootYes, Help: "multi-WAN: each member's state, round trip and loss, and which carry new connections",
		Desc: "dmzctl status uplinks: asks the daemon (GET /v1/uplinks) and prints one line per member, the WAN first, then the uplinks in file order.\n" +
			"A member marked with * carries new connections. Without uplinks in the document, the command says so.\n",
		Run: runUplinks}
}

const noUplinks = "no uplinks: this node has one WAN (multi-WAN is the uplinks: list in node.yml)"

func runUplinks(c *cli.Ctx, _ *cli.Args) int {
	code, body, err := cli.CallDaemon(c, http.MethodGet, "/v1/uplinks", nil)
	if err != nil {
		c.Fail(err)
		return 1
	}
	if code != 200 {
		c.Failf("GET /v1/uplinks: the daemon answered %d: %s", code, strings.TrimSpace(string(body)))
		return 1
	}
	var r struct {
		Uplinks  []mwansel.Status `json:"uplinks"`
		Switches int              `json:"switches"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		c.Failf("GET /v1/uplinks: %v", err)
		return 1
	}
	if len(r.Uplinks) == 0 {
		c.Println(noUplinks)
		return 0
	}
	for _, l := range FormatUplinks(r.Uplinks, r.Switches, time.Now()) {
		c.Println(l)
	}
	return 0
}

// FormatUplinks is the table of `dmzctl status uplinks`.
func FormatUplinks(us []mwansel.Status, switches int, now time.Time) []string {
	out := []string{fmt.Sprintf("  %-12s %-4s %-8s %9s %6s  %s", "MEMBER", "TIER", "STATE", "RTT", "LOSS", "SINCE")}
	for _, u := range us {
		mark := " "
		if u.Active {
			mark = "*"
		}
		rtt := "-"
		if u.RTT > 0 {
			rtt = fmt.Sprintf("%.1fms", float64(u.RTT.Microseconds())/1000)
		}
		since := "-"
		if !u.Since.IsZero() {
			since = now.Sub(u.Since).Round(time.Second).String() + " ago"
		}
		out = append(out, fmt.Sprintf("%s %-12s %-4d %-8s %9s %5.0f%%  %s", mark, u.Name, u.Tier, u.State, rtt, u.Loss*100, since))
	}
	return append(out, fmt.Sprintf("* carries new connections; %d switches since dmzd started", switches))
}
