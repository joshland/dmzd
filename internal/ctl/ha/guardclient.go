// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"os"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// GuardTimeout bounds one request to the guard's control socket (R-CLI-36, 11.10.2).
const GuardTimeout = 2 * time.Second

// Dial opens the guard's control socket; tests replace it.
var Dial = func(path string) (net.Conn, error) { return net.DialTimeout("unix", path, GuardTimeout) }

// Answer is a decoded control-socket answer.
type Answer struct {
	OK      bool
	Message string
	Raw     map[string]any
}

// GuardCall sends one request line to the guard's control socket and reads one line back (R-CLI-36).
func GuardCall(c *cli.Ctx, req any) (*Answer, error) {
	path := c.RP(paths.HAGuardSocket)
	unreachable := func(err error) error {
		reason := ctlnet.Errno(err)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			reason = "timed out"
		}
		return cli.Errorf("cannot reach the HA guard (%s): %s; is dmz-ha-guard.service running?", path, reason)
	}
	conn, err := Dial(path)
	if err != nil {
		return nil, unreachable(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(GuardTimeout))
	b, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return nil, unreachable(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil && line == "" && !errors.Is(err, os.ErrDeadlineExceeded) {
		line = "" // closed without an answer: not understood
	} else if err != nil && line == "" {
		return nil, unreachable(err)
	}
	var raw map[string]any
	if json.Unmarshal([]byte(line), &raw) != nil || raw == nil {
		return nil, cli.Errorf("the HA guard sent an answer that is not understood")
	}
	a := &Answer{Raw: raw}
	a.OK, _ = raw["ok"].(bool)
	a.Message, _ = raw["message"].(string)
	return a, nil
}
