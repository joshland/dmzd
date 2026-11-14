// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// KeaGateCommands are the two Kea control commands the gate sends on the local control socket (Q-HA-14 option (a), R-HA-33). They are one table
// because which command holds a hot-standby server out of partner-down is a fact the rig has to establish (phase L8: cut only UDP 51910, assert
// that exactly one DHCP server answers): Kea's ha-maintenance-start is documented as sent to the server that is to take over, so on the standby
// it may have the wrong direction. The daemon wires the gate from KeaGateEnv (on by default, "off" removes it).
type KeaGateCommands struct{ Hold, Release string }

// DefaultKeaGateCommands is the first candidate of Q-HA-14 (Kea ha-maintenance).
var DefaultKeaGateCommands = KeaGateCommands{Hold: "ha-maintenance-start", Release: "ha-maintenance-cancel"}

// KeaSocketGate is ha.KeaGate over Kea's control socket.
type KeaSocketGate struct {
	Cmds KeaGateCommands
	Sock string // logical socket path, default paths.KeaSocket
	Root string // the root the logical path lives under (paths.RP); empty is the real root
}

// Hold sends the hold or the release command; Kea's answer must be {"result": 0}.
func (k KeaSocketGate) Hold(hold bool) error {
	cmds := k.Cmds
	if cmds == (KeaGateCommands{}) {
		cmds = DefaultKeaGateCommands
	}
	cmd := cmds.Release
	if hold {
		cmd = cmds.Hold
	}
	sock := k.Sock
	if sock == "" {
		sock = paths.KeaSocket
	}
	return keaCommand(paths.RP(k.Root, sock), cmd)
}

// keaCommand sends one command without arguments and checks the result code of the answer.
func keaCommand(sock, cmd string) error {
	c, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte(`{"command": "` + cmd + `"}`)); err != nil {
		return err
	}
	var buf []byte
	tmp := make([]byte, 65536)
	for {
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if json.Valid(buf) {
			break
		}
		if err != nil {
			return fmt.Errorf("kea %s: no complete answer: %v", cmd, err)
		}
	}
	var a struct {
		Result int    `json:"result"`
		Text   string `json:"text"`
	}
	if json.Unmarshal(buf, &a) != nil {
		var list []struct {
			Result int    `json:"result"`
			Text   string `json:"text"`
		}
		if json.Unmarshal(buf, &list) != nil || len(list) == 0 {
			return fmt.Errorf("kea %s: unreadable answer", cmd)
		}
		a = list[0]
	}
	if a.Result != 0 {
		return fmt.Errorf("kea %s: result %d: %s", cmd, a.Result, a.Text)
	}
	return nil
}

// KeaGateEnv is the switch of the Kea takeover gate (Q-HA-14 option (a), R-HA-33, R-SW-43): "default" the gate is wired with
// DefaultKeaGateCommands; unset, empty or "off" removes it (opt-in); "<hold>,<release>" names the two Kea commands. The guard acts on it only in a paired pair with DHCP (Config.KeaNative).
// Which command holds a hot-standby server out of partner-down is for the rig (N13) to prove: a command with the wrong direction would put the active
// node's Kea in maintenance, and "off" is the way back.
const KeaGateEnv = "DMZ_KEA_GATE"

// GateFromEnv builds the gate the switch asks for; nil when it is "off" or its value is not understood (said in err, the guard then runs without).
func GateFromEnv(value, root string) (ha.KeaGate, error) {
	v := strings.TrimSpace(value)
	switch v {
	case "", "off":
		return nil, nil // opt-in (R-HA-33): the rig has not shown a Kea command pair that holds a standby out of partner-down
	case "default":
		return KeaSocketGate{Root: root}, nil
	}
	hold, release, ok := strings.Cut(v, ",")
	hold, release = strings.TrimSpace(hold), strings.TrimSpace(release)
	if !ok || hold == "" || release == "" || strings.ContainsAny(hold+release, "\"\\ \n") {
		return nil, fmt.Errorf("%s=%q: want \"default\" or \"<hold-command>,<release-command>\"", KeaGateEnv, value)
	}
	return KeaSocketGate{Cmds: KeaGateCommands{Hold: hold, Release: release}, Root: root}, nil
}
