// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// roleEvent is one line of the role history notify.sh keeps (R-HA-29). A split-ha slice's own events (a `slice` field) are not the node's role.
type roleEvent struct {
	Ts    int64
	From  string
	To    string
	Cause string
}

// parseRoleEvents is the node's role changes in the order of the file; lines that are not JSON, and slice events, are left out.
func parseRoleEvents(text string) []roleEvent {
	var out []roleEvent
	for _, l := range strings.Split(text, "\n") {
		var e struct {
			Ts    int64  `json:"ts"`
			Slice string `json:"slice"`
			From  string `json:"from"`
			To    string `json:"to"`
			Cause string `json:"cause"`
		}
		if json.Unmarshal([]byte(l), &e) != nil || e.Slice != "" || e.To == "" {
			continue
		}
		out = append(out, roleEvent{Ts: e.Ts, From: e.From, To: e.To, Cause: e.Cause})
	}
	return out
}

// takeoverStep is a `notify <STATE> steps` line of the journal (R-HA-48): when it was written and the milliseconds from the start of the script to `done`.
type takeoverStep struct {
	At    float64
	State string
	Ms    int
}

var stepsLine = regexp.MustCompile(`^(\d+(?:\.\d+)?)\s.*\bnotify (MASTER|BACKUP|FAULT|STOP) steps\b.*\bdone=\+(\d+)`)

// parseTakeoverSteps reads `journalctl -t dmz-ha -o short-unix`: one entry per steps line that reached `done`.
func parseTakeoverSteps(journal string) []takeoverStep {
	var out []takeoverStep
	for _, l := range strings.Split(journal, "\n") {
		m := stepsLine.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		at, _ := strconv.ParseFloat(m[1], 64)
		ms, _ := strconv.Atoi(m[3])
		out = append(out, takeoverStep{At: at, State: m[2], Ms: ms})
	}
	return out
}

// ago writes a duration in seconds as the two largest units: "37 s", "4 min 12 s", "11 h 23 min", "2 d 3 h".
func ago(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	d, h, m, s := sec/86400, sec%86400/3600, sec%3600/60, sec%60
	switch {
	case d > 0:
		return fmt.Sprintf("%d d %d h", d, h)
	case h > 0:
		return fmt.Sprintf("%d h %d min", h, m)
	case m > 0:
		return fmt.Sprintf("%d min %d s", m, s)
	}
	return fmt.Sprintf("%d s", s)
}

// sinceLines is R-HA-51: under the state, how long the node has been in it and since when (the startup, or the failover that put it there), and how long its last
// takeover took when it is known. now is epoch seconds; loc formats the times; steps may be empty (the journal could not be read, or holds none).
func sinceLines(now int64, loc *time.Location, events []roleEvent, steps []takeoverStep) []string {
	at := func(ts int64) string { return time.Unix(ts, 0).In(loc).Format("2006-01-02 15:04:05 MST") }
	if len(events) == 0 {
		return []string{"since        no role change recorded since boot"}
	}
	last := events[len(events)-1]
	how := "failover: " + last.From + " -> " + last.To
	if last.From == "none" || last.From == "" {
		how = "startup: the first role since boot"
	}
	if last.Cause != "" && last.Cause != "vrrp" {
		how += ", " + last.Cause
	}
	out := []string{fmt.Sprintf("since        %s (%s), %s", ago(now-last.Ts), at(last.Ts), how)}
	// the last transition to MASTER, and the journal's step line that belongs to it: the first one written at or after it
	var toMaster *roleEvent
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].To == "MASTER" {
			toMaster = &events[i]
			break
		}
	}
	if toMaster == nil {
		return append(out, "takeover     none since boot")
	}
	line := fmt.Sprintf("takeover     this node became MASTER at %s (%s ago)", at(toMaster.Ts), ago(now-toMaster.Ts))
	for _, s := range steps {
		if s.State == "MASTER" && int64(s.At)+1 >= toMaster.Ts && int64(s.At) <= toMaster.Ts+120 {
			return append(out, line+fmt.Sprintf("; its steps took %d ms (VRRP MASTER to done)", s.Ms))
		}
	}
	return append(out, line+"; its duration is not in the journal")
}

// printSince prints sinceLines for this node: the role history from /run, the steps from the journal of this boot.
func printSince(c *cli.Ctx) {
	text, _ := ctlnet.ReadTrim(c, paths.HAHistoryFile)
	var steps []takeoverStep
	if r, err := run(c, "journalctl", "-t", "dmz-ha", "-b", "--no-pager", "-q", "-o", "short-unix", "-n", "500"); err == nil && r.Code == 0 {
		steps = parseTakeoverSteps(r.Stdout)
	}
	nowT := c.Now()
	for _, l := range sinceLines(nowT.Unix(), nowT.Location(), parseRoleEvents(text), steps) {
		c.Println(l)
	}
}
