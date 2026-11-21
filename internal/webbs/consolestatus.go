// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// R-WEB-53: `status`, at every prompt of the console and as `dmzd-webbs status` from another terminal. It reads the state file and the log of the operating user
// (no root, like `log`, R-WEB-43) and the takeover's status file when there is one, and it changes nothing.

// TakeoverStatusFile is where `dmzctl host takeover` leaves its status (R-CLI-54); a copy of the two fields webbs reads, so webbs does not link the CLI.
const TakeoverStatusFile = "/var/lib/dmz/takeover-status.json"

// StatusOpts says where the facts are and what the caller knows that the files do not.
type StatusOpts struct {
	TakeoverFile string // default TakeoverStatusFile; absence is tolerated
	Node         string // this node's name (the pairing name); default the host name
	Now          func() time.Time
	Recent       int // activity lines shown (default 5)
}

// StatusData is what `status` says, before it is laid out.
type StatusData struct {
	Time         time.Time
	StepTitle    string // "2 Import"
	StepNote     string // what is complete
	Node         string
	Role         string // standalone, drives (paired), handed over to <peer>
	Paired       bool
	Peer         string
	PeerFP       string
	PairedSince  string
	Driver       Who
	DraftPath    string
	PeerDraft    string // "none", "sent to X", "received from X"
	Installed    string
	Takeover     string // empty: no takeover on record
	TakeoverNote string
	Next         string
	NextWho      string // console, page, peer
	Recent       []string
}

type logRec struct {
	ts    string
	event string
	f     map[string]string
}

// parseLogLine reads one line of the log (R-WEB-41): time, run, event, key=value fields with quoted values.
func parseLogLine(l string) (run string, r logRec, ok bool) {
	p := strings.Fields(l)
	if len(p) < 3 {
		return "", r, false
	}
	r = logRec{ts: p[0], event: p[2], f: map[string]string{}}
	rest := strings.TrimSpace(l[strings.Index(l, p[2])+len(p[2]):])
	for rest != "" {
		eq := strings.IndexByte(rest, '=')
		if eq < 0 {
			break
		}
		key := strings.TrimSpace(rest[:eq])
		rest = rest[eq+1:]
		var val string
		if strings.HasPrefix(rest, `"`) {
			end := 1
			for end < len(rest) && !(rest[end] == '"' && rest[end-1] != '\\') {
				end++
			}
			if end >= len(rest) {
				end = len(rest) - 1
			}
			val = strings.ReplaceAll(rest[1:end], `\"`, `"`)
			rest = strings.TrimSpace(rest[end+1:])
		} else {
			sp := strings.IndexByte(rest, ' ')
			if sp < 0 {
				sp = len(rest)
			}
			val, rest = rest[:sp], strings.TrimSpace(rest[sp:])
		}
		r.f[key] = val
	}
	return p[1], r, true
}

func clock(ts string) string {
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t.Format("15:04:05")
	}
	return ts
}

func nextStepOf(flow string) Step {
	st, ok := ParseStep(flow)
	if !ok {
		return StepDevice
	}
	if st.N() >= len(Steps) {
		return StepReview
	}
	return Steps[st.N()]
}

type takeoverFile struct {
	State           string `json:"state"`
	ConfirmDeadline string `json:"confirm_deadline"`
}

// CollectStatus builds the status from the files of the operating user. It writes nothing.
func CollectStatus(home string, o StatusOpts) StatusData {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	n := o.Recent
	if n < 1 {
		n = 5
	}
	d := StatusData{Time: now(), Node: o.Node, Driver: DriverNone, PeerDraft: "none", Installed: "nothing yet"}
	if d.Node == "" {
		d.Node, _ = os.Hostname()
	}
	st, haveState := ReadState(home)
	flow := st.Flow
	cur := nextStepOf(flow)
	d.StepTitle = cur.Title()
	if flow == "" {
		d.StepNote = "nothing completed yet"
	} else if s, ok := ParseStep(flow); ok {
		d.StepNote = "step " + s.Title() + " is complete"
	}
	// the log of the last run: pairing, driver, drafts
	lines, _ := TailLog(home, 500)
	var last []string
	for _, l := range lines {
		run, r, ok := parseLogLine(l)
		if !ok || (haveState && st.Run != "" && run != st.Run) {
			continue
		}
		last = append(last, l)
		switch r.event {
		case "pair-ended":
			if r.f["outcome"] == "paired" {
				d.Paired, d.Peer, d.PeerFP, d.PairedSince = true, r.f["peer"], r.f["fp"], clock(r.ts)
			}
		case "paired-by":
			d.Paired, d.Peer, d.PairedSince, d.PeerFP = true, r.f["peer"], clock(r.ts), ""
			d.Driver = DriverPeer
		case "driver":
			if d.Driver != DriverPeer || r.f["who"] == string(DriverNone) {
				d.Driver = Who(r.f["who"])
			}
		case "draft-saved":
			d.DraftPath = r.f["path"]
			if by := r.f["by"]; by != "" && by != "self" {
				d.PeerDraft = "received from " + by
			}
		case "peer-draft-sent":
			if r.f["result"] == "ok" {
				d.PeerDraft = "sent to " + r.f["peer"]
			} else {
				d.PeerDraft = "not accepted by " + r.f["peer"]
			}
		case "peer-draft-received":
			if r.f["result"] == "ok" {
				d.PeerDraft = "received from " + r.f["peer"]
				if d.Driver == DriverPeer {
					d.Driver = DriverNone
				}
			}
		}
	}
	if len(last) > n {
		last = last[len(last)-n:]
	}
	d.Recent = last
	handed := d.Paired && d.Driver == DriverPeer
	switch {
	case handed:
		d.Role = "handed over to " + d.Peer
	case d.Paired:
		d.Role = "drives the pair"
	default:
		d.Role = "standalone (not paired)"
	}
	if haveState && (st.Step == StepInstalled || st.Step == StepTakeoverRun) {
		d.Installed = st.Path
		if d.Installed == "" {
			d.Installed = "yes"
		}
	}
	if d.DraftPath == "" && haveState && (st.Step == StepDraftSaved || st.Step == StepPeerSaved) {
		d.DraftPath = st.Path
	}
	// the takeover's own status file; absent on a box where no takeover ran
	tf := o.TakeoverFile
	if tf == "" {
		tf = TakeoverStatusFile
	}
	var tk takeoverFile
	if b, err := os.ReadFile(tf); err == nil && json.Unmarshal(b, &tk) == nil && tk.State != "" {
		d.Takeover = tk.State
		switch tk.State {
		case "running":
			d.TakeoverNote = "the takeover is running"
		case "done":
			d.TakeoverNote = "waits for 'sudo dmzctl host confirm'"
			if tk.ConfirmDeadline != "" {
				d.TakeoverNote += " before " + tk.ConfirmDeadline + ", else it rolls back"
			}
		case "rolled-back":
			d.TakeoverNote = "the takeover was rolled back; the previous addresses were restored"
		case "failed":
			d.TakeoverNote = "the takeover failed; see 'sudo dmzctl host status'"
		}
	} else if haveState && st.Step == StepTakeoverRun {
		d.Takeover = "started"
		d.TakeoverNote = "started from here; waits for 'sudo dmzctl host confirm' or the rollback"
	}
	// what happens next, and who has to do it
	switch {
	case d.Takeover == "done" || d.Takeover == "started":
		d.Next, d.NextWho = "confirm the takeover: sudo dmzctl host confirm (else it rolls back)", "console"
	case d.Takeover == "running":
		d.Next, d.NextWho = "wait for the takeover to finish", "console"
	case d.Takeover == "rolled-back" || d.Takeover == "failed":
		d.Next, d.NextWho = "read the cause with 'sudo dmzctl host status', fix it, run the takeover again", "console"
	case haveState && st.Step == StepInstalled:
		d.Next, d.NextWho = "take the machine over: answer the takeover question or run sudo dmzctl bootstrap", "console"
	case handed:
		d.Next, d.NextWho = "wait until the configuration is executed on "+d.Peer, "peer"
	case d.DraftPath != "":
		d.Next, d.NextWho = "install the draft: sudo dmzd-webbs install "+d.DraftPath, "console"
	case d.Paired:
		d.Next, d.NextWho = "continue step "+d.StepTitle+" in the browser; the file of "+d.Peer+" is sent when you save", "page"
	default:
		d.Next, d.NextWho = "continue step "+d.StepTitle+" in the browser, or type pair on the console to pair", "page"
	}
	return d
}

// Render lays the status out in plain ASCII, at most 80 columns, one line per fact.
func (d StatusData) Render() string {
	var b strings.Builder
	row := func(label, v string) {
		for i, l := range wrapText(v, 80-14) {
			if i == 0 {
				fmt.Fprintf(&b, "  %-12s%s\n", label+":", l)
			} else {
				fmt.Fprintf(&b, "  %-12s%s\n", "", l)
			}
		}
	}
	fmt.Fprintf(&b, "dmzd-webbs status (%s)\n", d.Time.Format("15:04:05"))
	row("Step", d.StepTitle+" ("+d.StepNote+")")
	row("Node", d.Node+", "+d.Role)
	if d.Paired {
		fp := d.PeerFP
		if fp == "" {
			fp = "not shown by the peer"
		} else {
			fp = "certificate " + ShortFP(fp)
		}
		row("Peer", d.Peer+", paired since "+d.PairedSince+", "+fp)
	} else {
		row("Peer", "not paired")
	}
	row("Driver", string(d.Driver))
	if d.DraftPath != "" {
		row("Draft", "saved at "+d.DraftPath)
	} else {
		row("Draft", "none saved")
	}
	row("Peer draft", d.PeerDraft)
	row("Installed", d.Installed)
	if d.Takeover != "" {
		row("Takeover", d.Takeover+": "+d.TakeoverNote)
	} else {
		row("Takeover", "none on record")
	}
	row("Next", d.Next+" (who: "+d.NextWho+")")
	if len(d.Recent) > 0 {
		b.WriteString("  Recent:\n")
		for _, l := range d.Recent {
			b.WriteString("    " + fit(l, 76) + "\n")
		}
	}
	return plainASCII(b.String())
}

// Line is the one line the console shows while it waits; it changes only when the state changes (no clock in it).
func (d StatusData) Line() string {
	return fit("status: step "+d.StepTitle+"; "+d.Role+"; next: "+d.Next+" ("+d.NextWho+")", 78)
}

// RunStatus is `dmzd-webbs status`: the status of the operating user's last run, printed to out.
func RunStatus(out io.Writer, home string, o StatusOpts) {
	_, _ = io.WriteString(out, CollectStatus(home, o).Render())
}

// wrapText breaks s into lines of at most w columns at spaces.
func wrapText(s string, w int) []string {
	var out []string
	cur := ""
	for _, word := range strings.Fields(s) {
		for len(word) > w {
			if cur != "" {
				out, cur = append(out, cur), ""
			}
			out, word = append(out, word[:w]), word[w:]
		}
		switch {
		case cur == "":
			cur = word
		case len(cur)+1+len(word) <= w:
			cur += " " + word
		default:
			out, cur = append(out, cur), word
		}
	}
	if cur != "" || len(out) == 0 {
		out = append(out, cur)
	}
	return out
}

// fit cuts a line to w columns.
func fit(s string, w int) string {
	if len(s) > w {
		return s[:w-3] + "..."
	}
	return s
}

// plainASCII replaces anything outside printable ASCII (and the line end) with '?': a virtual console and a dumb ssh terminal must show every line.
func plainASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || (r >= 32 && r < 127) {
			return r
		}
		return '?'
	}, s)
}
