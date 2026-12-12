// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"encoding/json"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
)

// `dmzctl ha sync` (Q-HA-12, R-HA-18): the switch that turns the node-to-node sync off on purpose (a stepped migration, an A/B test), the status of the last attempts,
// and the push of this node's shared sections to the peer (R-CLI-87).

func syncSpec() *cli.Spec {
	return &cli.Spec{
		Name: "sync", Help: "the sync with the peer: status, off (for a stepped migration or an A/B test), on",
		Subs: []*cli.Spec{
			{Name: "status", Help: "is sync on, and what did the last push and key sync do", Run: runSyncStatus},
			{Name: "off", Help: "switch sync off on this node: nothing is pushed to it, it pushes nothing, it pulls no keys; the drift is shown as intended",
				Flags: []*cli.Flag{{Names: []string{"--reason"}, Dest: "reason", Kind: cli.String, Help: "why (shown in the status, the doctor and the refusals)"}}, Run: runSyncOff},
			{Name: "on", Help: "switch sync back on", Run: runSyncOn},
			{Name: "push", Help: "send this node's shared sections (firewall, vpn, dns, monitor, performance) to the peer: plan there, apply, check, confirm; run it on the primary",
				Flags: []*cli.Flag{{Names: []string{"--window"}, Dest: "window", Kind: cli.Int, Metavar: "MIN", Help: "the peer's rollback window in minutes (1 to 60; default 5)"}}, Run: runSyncPush},
		},
	}
}

// runSyncPush is `dmzctl ha sync push` (R-CLI-87): POST /v1/sync/push on this node's daemon, over its root socket, and the result in plain words.
func runSyncPush(c *cli.Ctx, a *cli.Args) int {
	m, err := haOn(c, a)
	if err != nil {
		return c.Fail(err)
	}
	h, err := api.ReadSyncHold(c.Root())
	if err != nil {
		return c.Fail(err)
	}
	if h.Off {
		return c.Failf("nothing pushed: %s", h.Message())
	}
	if m.Admin == nil || m.Admin.PeerAPI == nil {
		return c.Failf("nothing pushed: this node has no link to its peer's API (admin.peer is not configured); `dmzctl ha peer setup` links the pair, then push again")
	}
	w := a.Int("window")
	if w < 0 || w > 60 {
		return c.Failf("--window must be 1 to 60 minutes")
	}
	if st := ctlnet.ReadHAState(c); st == "BACKUP" || (st == "" && !m.Ha.IsPrimary()) {
		// Q-HA-38: "strongly encourage the user not to change the standby node"; a warning, never a refusal (the standby may be right after a failover)
		fmt.Fprintf(c.Stderr, "WARNING: this node is the standby (%s, role %s). Edits and pushes belong on the active node, reached on the VIP: correct the primary and run `dmzctl ha sync push` there.\n"+
			"Pushing from here makes the peer take THIS node's shared sections. Go on only if this node is the one that is right.\n", orUnknown(st), m.Ha.Role)
	}
	body := map[string]int{}
	if w > 0 {
		body["window_minutes"] = w
	}
	code, out, err := cli.CallDaemon(c, http.MethodPost, "/v1/sync/push", body)
	if err != nil {
		return c.Fail(err)
	}
	return printPush(c, code, out)
}

func orUnknown(s string) string {
	if s == "" {
		return "no VRRP state yet"
	}
	return "VRRP " + s
}

// printPush prints the answer of POST /v1/sync/push and returns the exit status: 0 when the push got through (or there was nothing to push), 1 otherwise.
func printPush(c *cli.Ctx, code int, out []byte) int {
	if code == http.StatusOK {
		var r api.PushResult
		if err := json.Unmarshal(out, &r); err != nil {
			return c.Failf("the daemon's answer does not parse: %v", err)
		}
		switch {
		case r.Plan == nil:
			c.Printf("nothing to push: the peer already has the same shared sections (%s)\n", strings.Join(sharedNames(append(r.Skipped, r.PeerUnknown...)), ", "))
		case !r.Changed:
			c.Printf("nothing to push: the peer planned this node's shared sections (%s) and nothing on it would change\n", strings.Join(sharedNames(append(r.Skipped, r.PeerUnknown...)), ", "))
		default:
			c.Println("pushed: the peer planned this node's shared sections, applied them under its rollback timer, its API answered, and the apply is confirmed")
			for _, f := range r.Plan.Files {
				c.Printf("  %-8s %s\n", f.Action, f.Path)
			}
			for _, s := range r.Plan.Services {
				c.Printf("  %-8s %s\n", s.Action, s.Name)
			}
		}
		printZoneDiff(c, r.ZoneDiff)
		if len(r.Skipped) > 0 {
			c.Printf("not pushed, blocked by sync.block on this node or the peer (R-HA-57): %s\n", strings.Join(r.Skipped, ", "))
		}
		if len(r.PeerUnknown) > 0 { // report-131
			c.Printf("not pushed, the peer's dmzd is older and does not know: %s (upgrade the peer, then push again)\n", strings.Join(r.PeerUnknown, ", "))
		}
		return 0
	}
	var e struct {
		Error   string          `json:"error"`
		SyncOff bool            `json:"sync_off"`
		Result  *api.PushResult `json:"result"`
	}
	_ = json.Unmarshal(out, &e)
	if e.Error == "" {
		e.Error = fmt.Sprintf("the daemon answered %d: %s", code, strings.TrimSpace(string(out)))
	}
	if e.SyncOff || code == http.StatusConflict && strings.Contains(e.Error, "sync is switched off on this node") {
		return c.Failf("nothing pushed: %s", e.Error)
	}
	res, _ := api.ReadSyncResults(c.Root())
	last, recorded := res["push"]
	raw := e.Error
	if recorded && !last.OK && last.Detail != "" {
		raw = last.Detail
	}
	c.Printf("push FAILED %s\n", pushStage(raw, e.Result))
	if recorded && !last.OK && last.Cause != "" {
		c.Printf("  cause    %s\n", last.Cause)
	}
	c.Printf("  %s\n", e.Error)
	if e.Result != nil {
		printZoneDiff(c, e.Result.ZoneDiff)
	}
	return 1
}

// pushStage names where a push stopped, from the raw error of api.Service.Push (the four steps of the peer-sync contract).
func pushStage(raw string, r *api.PushResult) string {
	switch {
	case strings.Contains(raw, "pair protocol skew"):
		return "before the plan: the nodes' pair protocol versions are outside the window; nothing was sent"
	case strings.Contains(raw, "cannot take these sections") || strings.Contains(raw, "plan fails"):
		return "at step 1, the plan on the peer: nothing was applied"
	case strings.Contains(raw, "apply failed"):
		return "at step 2, the apply on the peer: its rollback timer or the engine leaves it as it was"
	case strings.Contains(raw, "did not answer after the apply"):
		return "at step 3, the check of the peer's API after the apply: the peer was asked to roll back"
	case strings.Contains(raw, "no pending apply") || strings.Contains(raw, "confirm failed"):
		return "at step 4, the confirm on the peer: its rollback timer rolls it back"
	case r != nil && r.Changed:
		return "after the apply on the peer"
	}
	return "before the plan: nothing was sent to the peer"
}

func printZoneDiff(c *cli.Ctx, zd []api.ZoneDiff) {
	for _, z := range zd {
		k := z.Key
		if k == "" {
			k = "(the zone)"
		}
		c.Printf("  zone %s %s differed\n", z.Zone, k)
	}
}

func runSyncStatus(c *cli.Ctx, a *cli.Args) int {
	if _, err := haOn(c, a); err != nil {
		return c.Fail(err)
	}
	printSync(c)
	return 0
}

func runSyncOff(c *cli.Ctx, a *cli.Args) int {
	if _, err := haOn(c, a); err != nil {
		return c.Fail(err)
	}
	by := c.Env("SUDO_USER")
	if by == "" {
		by = c.Env("USER")
	}
	if by == "" {
		by = "root"
	}
	if err := api.SetSyncHold(c.Root(), true, a.Str("reason"), by); err != nil {
		return c.Fail(err)
	}
	c.Println("sync is now OFF on this node: nothing is pushed to it, it pushes nothing, it pulls no keys. The nodes will differ; `dmzctl ha status` and the doctor say so as intended, with your reason.")
	c.Println("Switch it on again with `dmzctl ha sync on` when the stepped change or the test is done, then push from the node that is right (`dmzctl ha sync push`, normally on the primary).")
	return 0
}

func runSyncOn(c *cli.Ctx, a *cli.Args) int {
	if _, err := haOn(c, a); err != nil {
		return c.Fail(err)
	}
	if err := api.SetSyncHold(c.Root(), false, "", ""); err != nil {
		return c.Fail(err)
	}
	c.Println("sync is ON again on this node. If the nodes differ now, `dmzctl doctor` shows how; push the shared sections from the node that is right (`dmzctl ha sync push`, normally on the primary).")
	return 0
}

// printSync is the sync part of `ha status` and of `ha sync status`.
func printSync(c *cli.Ctx) {
	h, err := api.ReadSyncHold(c.Root())
	if err != nil {
		c.Printf("  sync             unknown (%v)\n", err)
		return
	}
	if h.Off {
		c.Printf("  sync             OFF: %s\n", strings.TrimSuffix(strings.TrimPrefix(h.Message(), "sync is switched off on this node"), "; `dmzctl ha sync on` switches it back on"))
	} else {
		c.Println("  sync             on")
	}
	if b, err := config.ReadFile(c.ConfigPath(nil)); err == nil { // R-HA-57: the configured block
		if blk := api.SyncBlockOf(b); len(blk.Block) > 0 {
			since := api.SyncBlockSince(c.Root(), blk, c.Now())
			var parts []string
			for _, cat := range blk.Block {
				parts = append(parts, fmt.Sprintf("%s (%d days)", cat, int(c.Now().Sub(since[cat]).Hours()/24)))
			}
			c.Printf("  sync.block       %s: %s\n", strings.Join(parts, ", "), blk.Reason)
		}
	}
	res, err := api.ReadSyncResults(c.Root())
	if err != nil {
		c.Printf("  last sync        unknown (%v)\n", err)
		return
	}
	kinds := make([]string, 0, len(res))
	for k := range res {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		r := res[k]
		ago := c.Now().Sub(r.At).Round(time.Second)
		if r.OK {
			c.Printf("  last %-12s ok, %s ago\n", k, ago)
			continue
		}
		c.Printf("  last %-12s FAILED %s ago (%s)\n", k, ago, r.Cause)
		c.Printf("    %s\n", r.Error)
	}
}

// sharedNames is the shared sections the push compares, without the blocked ones: what "nothing to push" covers.
func sharedNames(skipped []string) []string {
	var out []string
	for _, n := range api.SharedSections {
		if !slices.Contains(skipped, n) {
			out = append(out, n)
		}
	}
	return out
}
