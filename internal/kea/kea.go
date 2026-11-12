// SPDX-License-Identifier: GPL-2.0-only

// Package kea is the Kea control-socket client and the lease model (R-CLI-10). The daemons and the CLI both use it; it imports no command package (A-7).
package kea

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// Dial is the control-socket dialer the commands use; tests replace it.
var Dial Dialer = UnixDialer

// Dialer opens the control socket; tests replace it.
type Dialer func(path string, timeout time.Duration) (net.Conn, error)

// UnixDialer is the real dialer.
func UnixDialer(path string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", path, timeout)
}

// Client talks to the Kea control socket (R-CLI-10).
type Client struct {
	Path    string
	Dial    Dialer
	Timeout time.Duration // per read; 5 s when zero
}

// Reply is the answer to one command.
type Reply struct {
	Args  json.RawMessage // the `arguments` object, nil when absent
	Empty bool            // result 3: nothing found
	Text  string
}

// Command sends {"command": cmd, "service": ["dhcp4"][, "arguments": args]} and reads until the bytes parse as JSON (R-CLI-10). A list reply
// uses its first element; result 0 gives the arguments, 3 an empty reply, anything else `Kea <cmd>: <text>`.
func (k *Client) Command(cmd string, args map[string]any) (*Reply, error) {
	timeout := k.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dial := k.Dial
	if dial == nil {
		dial = UnixDialer
	}
	req := map[string]any{"command": cmd, "service": []string{"dhcp4"}}
	if len(args) > 0 {
		req["arguments"] = args
	}
	body, _ := json.Marshal(req)
	raw, err := k.exchange(dial, body, timeout)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, cli.Errorf("Kea returned an empty or unreadable response")
	}
	return parseReply(cmd, raw)
}

func (k *Client) exchange(dial Dialer, body []byte, timeout time.Duration) ([]byte, error) {
	conn, err := dial(k.Path, timeout)
	if err != nil {
		return nil, k.connErr(err)
	}
	defer conn.Close()
	if _, err := conn.Write(body); err != nil {
		return nil, k.connErr(err)
	}
	var buf []byte
	chunk := make([]byte, 65536)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		n, err := conn.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if n > 0 && json.Valid(buf) {
			return buf, nil
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, nil
			}
			return nil, k.connErr(err)
		}
	}
}

func (k *Client) connErr(err error) error {
	var ne net.Error
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return cli.Errorf("Kea control socket %s not found (is kea-dhcp4 running?)", k.Path)
	case errors.Is(err, fs.ErrPermission):
		return cli.Errorf("no permission on %s (run as root)", k.Path)
	case errors.As(err, &ne) && ne.Timeout():
		return cli.Errorf("Kea control socket %s: timed out", k.Path)
	}
	return cli.Errorf("Kea control socket %s: %v", k.Path, err)
}

func parseReply(cmd string, raw []byte) (*Reply, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '[' { // kea-ctrl-agent style: one entry per service
		var l []json.RawMessage
		if err := json.Unmarshal(raw, &l); err != nil {
			return nil, cli.Errorf("Kea returned an empty or unreadable response")
		}
		if len(l) == 0 {
			raw = []byte("{}")
		} else {
			raw = l[0]
		}
	}
	var r struct {
		Result    *int            `json:"result"`
		Text      string          `json:"text"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, cli.Errorf("Kea returned an empty or unreadable response")
	}
	res := 1
	if r.Result != nil {
		res = *r.Result
	}
	switch res {
	case 0:
		if string(r.Arguments) == "null" {
			r.Arguments = nil
		}
		return &Reply{Args: r.Arguments, Text: r.Text}, nil
	case 3:
		return &Reply{Empty: true, Text: r.Text}, nil
	}
	text := r.Text
	if text == "" {
		text = "error"
	}
	return nil, cli.Errorf("Kea %s: %s", cmd, text)
}

// Lease is a lease4-get-all object (R-CLI-10).
type Lease struct {
	IP       string `json:"ip-address"`
	MAC      string `json:"hw-address"`
	Hostname string `json:"hostname"`
	CLTT     int64  `json:"cltt"`
	ValidLft int64  `json:"valid-lft"`
	State    int    `json:"state"`
}

// Expiry is cltt + valid-lft.
func (l Lease) Expiry() int64 { return l.CLTT + l.ValidLft }

// Status is `declined` (state 1), `expired` (state 2 or expiry <= now) or `active` (R-CLI-10).
func (l Lease) Status(now float64) string {
	switch {
	case l.State == 1:
		return "declined"
	case l.State == 2 || float64(l.Expiry()) <= now:
		return "expired"
	}
	return "active"
}

// Leases is `lease4-get-all`.
func (k *Client) Leases() ([]Lease, error) {
	r, err := k.Command("lease4-get-all", nil)
	if err != nil {
		return nil, err
	}
	if r.Empty || r.Args == nil {
		return nil, nil
	}
	var a struct {
		Leases []Lease `json:"leases"`
	}
	if err := json.Unmarshal(r.Args, &a); err != nil {
		return nil, cli.Errorf("Kea returned an empty or unreadable response")
	}
	return a.Leases, nil
}

// Filter is the selection of `dhcp leases`.
type Filter struct {
	MAC, IP, Host   string // MAC already normalised
	Active, Expired bool
}

// FilterLeases applies the filters and sorts by IP address (numerically).
func FilterLeases(leases []Lease, f Filter, now float64) []Lease {
	var out []Lease
	for _, l := range leases {
		if f.MAC != "" && strings.ToLower(l.MAC) != f.MAC {
			continue
		}
		if f.IP != "" && l.IP != f.IP {
			continue
		}
		if f.Host != "" && !strings.Contains(strings.ToLower(l.Hostname), strings.ToLower(f.Host)) {
			continue
		}
		st := l.Status(now)
		if f.Active && st != "active" {
			continue
		}
		if f.Expired && st != "expired" {
			continue
		}
		out = append(out, l)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, e1 := netip.ParseAddr(out[i].IP)
		b, e2 := netip.ParseAddr(out[j].IP)
		if e1 != nil || e2 != nil {
			return out[i].IP < out[j].IP
		}
		return a.Less(b)
	})
	return out
}

// pyStr formats a decoded JSON value as Python's str() would (numbers as written, booleans True/False, null None).
// PyStr formats a value as Python str() would, for the lease table.
func PyStr(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case bool:
		if x {
			return "True"
		}
		return "False"
	case string:
		return x
	case json.Number:
		return x.String()
	}
	return fmt.Sprint(v)
}
