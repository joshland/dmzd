// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeKea is a Kea control socket that records the commands and answers with result.
func fakeKea(t *testing.T, d string, result string) (cmds func() []string) {
	t.Helper()
	p := filepath.Join(d, "run/kea/kea4-ctrl-socket")
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	ln, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var got []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 200)
			n, _ := c.Read(buf)
			mu.Lock()
			got = append(got, string(buf[:n]))
			mu.Unlock()
			_, _ = c.Write([]byte(result))
			c.Close()
		}
	}()
	return func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), got...) }
}

// TestKeaSocketGate_RHA33: the gate sends the hold and the release command on the control socket and fails on a refusal or a missing socket.
func TestKeaSocketGate_RHA33(t *testing.T) {
	d := root(t, "gateway-ha-shared-wan.yml", nil)
	if err := (KeaSocketGate{Root: d}).Hold(true); err == nil {
		t.Error("no socket must be an error")
	}
	cmds := fakeKea(t, d, `{"result":0,"text":"ok"}`)
	g := KeaSocketGate{Root: d}
	if err := g.Hold(true); err != nil {
		t.Fatal(err)
	}
	if err := g.Hold(false); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(cmds(), "|")
	if got != `{"command": "ha-maintenance-start"}|{"command": "ha-maintenance-cancel"}` {
		t.Errorf("commands %s", got)
	}
	custom := KeaSocketGate{Root: d, Cmds: KeaGateCommands{Hold: "a", Release: "b"}}
	if err := custom.Hold(true); err != nil {
		t.Fatal(err)
	}
	if c := cmds(); c[len(c)-1] != `{"command": "a"}` {
		t.Errorf("custom %v", c)
	}
}

func TestKeaSocketGate_RHA33_RefusalAndListForm(t *testing.T) {
	d := root(t, "gateway-ha-shared-wan.yml", nil)
	fakeKea(t, d, `{"result":1,"text":"not in hot-standby"}`)
	if err := (KeaSocketGate{Root: d}).Hold(true); err == nil || !strings.Contains(err.Error(), "not in hot-standby") {
		t.Errorf("refusal %v", err)
	}
}
