// SPDX-License-Identifier: GPL-2.0-only

package hapeer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/hassh"
)

// RespondCmd is what the primary runs on the secondary: one request on stdin, one answer on stdout (R-CLI-84).
const RespondCmd = "dmzctl ha peer setup --respond"

type request struct {
	Op string          `json:"op"`
	In json.RawMessage `json:"in,omitempty"`
}

type response struct {
	Out   json.RawMessage `json:"out,omitempty"`
	Error string          `json:"error,omitempty"`
}

// remoteNode is the secondary over the ssh session: each call is one `--respond` run, printed before it runs (R-CLI-76: every command is shown). Secrets
// travel sealed on stdin, never on a command line.
type remoteNode struct {
	r   hassh.Remote
	say func(string, ...any)
}

// NewRemote is the node at the other end of the session.
func NewRemote(r hassh.Remote, say func(string, ...any)) Node { return &remoteNode{r: r, say: say} }

func (n *remoteNode) call(ctx context.Context, op string, timeout time.Duration, in, out any) error {
	var raw json.RawMessage
	if in != nil {
		raw, _ = json.Marshal(in)
	}
	b, _ := json.Marshal(request{Op: op, In: raw})
	n.say("  [%s] # %s (%s)", n.r.Dest(), RespondCmd, op)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	o, e, err := n.r.Run(ctx, RespondCmd, b, true)
	var resp response
	lines := strings.Split(strings.TrimSpace(o), "\n")
	if jerr := json.Unmarshal([]byte(lines[len(lines)-1]), &resp); jerr != nil {
		tail := strings.TrimSpace(e)
		if tail == "" {
			tail = strings.TrimSpace(o)
		}
		if err == nil {
			err = jerr
		}
		if strings.Contains(tail, "--respond") || strings.Contains(tail, "unknown") {
			return fmt.Errorf("the secondary's dmzctl has no ha peer setup: upgrade it first (%v: %s)", err, tail)
		}
		return fmt.Errorf("%v: %s", err, tail)
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	if out != nil {
		return json.Unmarshal(resp.Out, out)
	}
	return nil
}

func (n *remoteNode) Facts(ctx context.Context) (*Facts, error) {
	var f Facts
	return &f, n.call(ctx, "facts", time.Minute, nil, &f)
}

func (n *remoteNode) Prepare(ctx context.Context, r PrepareReq) (*Offer, error) {
	var o Offer
	return &o, n.call(ctx, "prepare", time.Minute, r, &o)
}

func (n *remoteNode) Accept(ctx context.Context, r AcceptReq) (*Public, error) {
	var p Public
	return &p, n.call(ctx, "accept", time.Minute, r, &p)
}

func (n *remoteNode) Plan(ctx context.Context, doc string) (*PlanResult, error) {
	var p PlanResult
	return &p, n.call(ctx, "plan", 5*time.Minute, doc, &p)
}

func (n *remoteNode) Apply(ctx context.Context, r ApplyReq) (string, error) {
	var id string
	return id, n.call(ctx, "apply", 10*time.Minute, r, &id)
}

func (n *remoteNode) Confirm(ctx context.Context, id string) error {
	return n.call(ctx, "confirm", 2*time.Minute, id, nil)
}

func (n *remoteNode) Rollback(ctx context.Context) error {
	return n.call(ctx, "rollback", 10*time.Minute, nil, nil)
}

func (n *remoteNode) Probe(ctx context.Context, doc string) (*ProbeResult, error) {
	var p ProbeResult
	return &p, n.call(ctx, "probe", time.Minute, doc, &p)
}

func (n *remoteNode) Revoke(ctx context.Context, r RevokeReq) (int, error) {
	var k int
	return k, n.call(ctx, "revoke", time.Minute, r, &k)
}

func (n *remoteNode) Teardown(ctx context.Context, peerName string) error {
	return n.call(ctx, "teardown", time.Minute, peerName, nil)
}

func (n *remoteNode) Doctor(ctx context.Context) (*DoctorResult, error) {
	var d DoctorResult
	return &d, n.call(ctx, "doctor", 4*time.Minute, nil, &d)
}

func (n *remoteNode) Journal(ctx context.Context) error {
	return n.call(ctx, "journal", time.Minute, nil, nil)
}

// respond is the secondary's side: one request from stdin, run by Local, one answer on stdout.
func respond(c *cli.Ctx) int {
	var req request
	if err := json.NewDecoder(io.LimitReader(c.Stdin, 8<<20)).Decode(&req); err != nil {
		return c.Failf("ha peer setup --respond: cannot read the request: %v", err)
	}
	out, err := dispatch(c.Ctx, &Local{C: c}, req)
	resp := response{}
	if err != nil {
		resp.Error = err.Error()
	} else if out != nil {
		resp.Out, _ = json.Marshal(out)
	}
	b, _ := json.Marshal(resp)
	c.Println(string(b))
	return 0
}

func dispatch(ctx context.Context, l *Local, req request) (any, error) {
	in := func(v any) error {
		if len(req.In) == 0 {
			return errors.New("the request has no input")
		}
		return json.Unmarshal(req.In, v)
	}
	switch req.Op {
	case "facts":
		return l.Facts(ctx)
	case "prepare":
		var r PrepareReq
		if err := in(&r); err != nil {
			return nil, err
		}
		return l.Prepare(ctx, r)
	case "accept":
		var r AcceptReq
		if err := in(&r); err != nil {
			return nil, err
		}
		return l.Accept(ctx, r)
	case "plan":
		var doc string
		if err := in(&doc); err != nil {
			return nil, err
		}
		return l.Plan(ctx, doc)
	case "apply":
		var r ApplyReq
		if err := in(&r); err != nil {
			return nil, err
		}
		return l.Apply(ctx, r)
	case "confirm":
		var id string
		if err := in(&id); err != nil {
			return nil, err
		}
		return nil, l.Confirm(ctx, id)
	case "rollback":
		return nil, l.Rollback(ctx)
	case "probe":
		var doc string
		if err := in(&doc); err != nil {
			return nil, err
		}
		return l.Probe(ctx, doc)
	case "revoke":
		var r RevokeReq
		if err := in(&r); err != nil {
			return nil, err
		}
		return l.Revoke(ctx, r)
	case "teardown":
		var name string
		if err := in(&name); err != nil {
			return nil, err
		}
		return nil, l.Teardown(ctx, name)
	case "doctor":
		return l.Doctor(ctx)
	case "journal":
		return nil, l.Journal(ctx)
	}
	return nil, fmt.Errorf("unknown request %q", req.Op)
}
