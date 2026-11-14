// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// The control protocol (docs/contracts/names-socket.md, intake and operator interface): one JSON request line on the unix socket, one JSON response line. The Kea hook
// sends `event` (a batch for leases4_committed); dmzctl sends `status`, `leases`, `reconcile` and `reload`. The socket is root:kea 0660, the commands
// that change nothing but the schedule are the only ones the hook needs.

// Request is one line from a client.
type Request struct {
	Cmd    string  `json:"cmd"` // event | status | leases | reconcile | reload | kick
	Events []Event `json:"events,omitempty"`
	Reason string  `json:"reason,omitempty"` // for reconcile: why (vrrp, ha-state, operator)
	Remote bool    `json:"remote,omitempty"` // for event: the events come from the peer or an external DHCP server through the API, so they are not forwarded again
}

// Response is the one line back.
type Response struct {
	OK     bool    `json:"ok"`
	Error  string  `json:"error,omitempty"`
	Status *Status `json:"status,omitempty"`
	Rows   []Row   `json:"rows,omitempty"`
}

// Handle runs one request against the engine.
func Handle(ctx context.Context, e *Engine, rq Request) Response {
	switch rq.Cmd {
	case "event":
		for _, ev := range rq.Events {
			if err := e.Event(ev); err != nil {
				return Response{Error: err.Error()}
			}
		}
		if !rq.Remote {
			e.forward(rq.Events)
		}
		return Response{OK: true}
	case "status":
		st := e.Status()
		return Response{OK: true, Status: &st}
	case "leases":
		return Response{OK: true, Rows: e.Rows()}
	case "reconcile":
		reason := rq.Reason
		if reason == "" {
			reason = "operator"
		}
		if err := e.Reconcile(ctx, reason); err != nil {
			return Response{Error: err.Error()}
		}
		return Response{OK: true}
	case "kick": // dnsdist (re)started: push the table again
		e.Kick()
		return Response{OK: true}
	case "reload":
		if err := e.ReloadNow(ctx); err != nil {
			return Response{Error: err.Error()}
		}
		return Response{OK: true}
	}
	return Response{Error: fmt.Sprintf("unknown command %q", rq.Cmd)}
}

// Listen opens the unix socket (replacing a stale one) with the given group (empty: no chown) and mode.
func Listen(path string, gid int, mode os.FileMode) (net.Listener, error) {
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if gid >= 0 {
		_ = os.Chown(path, 0, gid)
	}
	if err := os.Chmod(path, mode); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// Serve answers requests until the listener closes.
func Serve(ctx context.Context, ln net.Listener, e *Engine) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
			var rq Request
			line, err := bufio.NewReaderSize(c, 4096).ReadBytes('\n')
			if err == nil || len(line) > 0 {
				err = json.Unmarshal(line, &rq)
			}
			var resp Response
			if err != nil {
				resp = Response{Error: "bad request: " + err.Error()}
			} else {
				resp = Handle(ctx, e, rq)
			}
			b, _ := json.Marshal(resp)
			_, _ = c.Write(append(b, '\n'))
		}()
	}
}

// Call sends one request to the daemon at path and reads the response.
func Call(path string, rq Request, timeout time.Duration) (*Response, error) {
	c, err := net.DialTimeout("unix", path, timeout)
	if err != nil {
		return nil, fmt.Errorf("the lease-names daemon is not reachable at %s: %v", path, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	b, _ := json.Marshal(rq)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	line, err := bufio.NewReaderSize(c, 64<<10).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return nil, fmt.Errorf("no answer from the lease-names daemon: %v", err)
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, fmt.Errorf("unreadable answer from the lease-names daemon: %v", err)
	}
	if !resp.OK {
		return &resp, fmt.Errorf("%s", strings.TrimSpace(resp.Error))
	}
	return &resp, nil
}
