// SPDX-License-Identifier: GPL-2.0-only

// Package emergency is `dmzctl emergency` (R-CLI-58): open, close and show the emergency API listener of the running dmzd, over its root-only unix socket.
//
//	dmzctl emergency listen-on INTERFACE [--address ADDR] [--from CIDR]... [--for DURATION]
//	dmzctl emergency off
//	dmzctl emergency status
package emergency

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/emergency"
)

func init() { cli.Register(Spec()) }

// Spec is the `emergency` command group.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "emergency", Root: cli.RootYes, Help: "open a temporary API listener for one source network (root, console)",
		Desc: "dmzctl emergency: a way in when the normal ones are gone. Root on the box; dmzd runs the listener.\n\n" +
			"  dmzctl emergency listen-on INTERFACE [--address ADDR] [--from CIDR]... [--for 30m]\n" +
			"      listen on the private IPv4 address of INTERFACE (or ADDR), admit --from (default: all of RFC1918) to the API port, start the TLS listener,\n" +
			"      print a one-time token (scope apply). INTERFACE must have an address. A public ADDR, or a WAN-side INTERFACE, needs --from\n" +
			"  dmzctl emergency status     address, source network, time left (never the token)\n" +
			"  dmzctl emergency off        close it now; everything is reverted\n\n" +
			"--from may be given more than once. The default lifetime is 30 minutes, the maximum 60. It is closed and its rule removed when the time ends; dmzctl doctor\n" +
			"raises a critical finding while it is open.\n",
		Subs: []*cli.Spec{
			{Name: "listen-on", Help: "open the listener",
				Args: []*cli.Arg{{Name: "INTERFACE", N: cli.One, CompleteCmd: "ls /sys/class/net 2>/dev/null", OnMissing: interfaceList, Help: "the interface to listen on; it must have an address"}},
				Flags: []*cli.Flag{
					{Names: []string{"--address"}, Dest: "address", Kind: cli.String, Metavar: "ADDR", Help: "one IP address, never a wildcard or a name (default: the interface's one private IPv4 address)"},
					{Names: []string{"--from"}, Dest: "from", Kind: cli.Append, Metavar: "CIDR", Help: "a source network admitted, repeatable (default: 10/8, 172.16/12, 192.168/16; required for a public address or a WAN-side interface; never 0.0.0.0/0 or ::/0)"},
					{Names: []string{"--for"}, Dest: "for", Kind: cli.String, Metavar: "DURATION", Help: "how long it stays open (default 30m, at most 60m)"},
				}, Run: runListenOn},
			{Name: "off", Help: "close the listener and revert everything", Run: runOff},
			{Name: "status", Help: "show the open listener", Run: runStatus},
		},
	}
}

func client(c *cli.Ctx) (*http.Client, error) {
	if c.Socket == "" {
		return nil, cli.Errorf("no dmzd socket: the emergency listener is run by the dmzd daemon (start dmzd.service)")
	}
	conn, err := net.DialTimeout("unix", c.Socket, time.Second)
	if err != nil {
		return nil, cli.Errorf("dmzd does not answer on %s (%v): is dmzd.service running? You are root on the console, so check `systemctl status dmzd`", c.Socket, err)
	}
	_ = conn.Close()
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", c.Socket)
	}}}, nil
}

func call(c *cli.Ctx, method string, body any) (int, []byte, error) {
	hc, err := client(c)
	if err != nil {
		return 0, nil, err
	}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(c.Ctx, method, "http://dmzd/v1/emergency", rd)
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, out, err
}

func apiError(code int, b []byte) error {
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(b, &e)
	if e.Error == "" {
		e.Error = fmt.Sprintf("dmzd answered %d", code)
	}
	return cli.Errorf("%s", e.Error)
}

// interfaceList is printed after the usage error of a missing INTERFACE: the interfaces of this machine that have an address (Q-CLI-17 item 1).
// A failing `ip` leaves it empty.
func interfaceList(c *cli.Ctx) string {
	if c.Runner == nil {
		return ""
	}
	res := c.Runner.Run(c.Ctx, apply.Cmd{Argv: []string{"ip", "-j", "addr", "show"}})
	if !res.OK() {
		return ""
	}
	var l []struct {
		Name     string `json:"ifname"`
		AddrInfo []struct {
			Local string `json:"local"`
		} `json:"addr_info"`
	}
	if json.Unmarshal([]byte(res.Stdout), &l) != nil {
		return ""
	}
	var b strings.Builder
	for _, i := range l {
		if len(i.AddrInfo) == 0 {
			continue
		}
		var as []string
		for _, a := range i.AddrInfo {
			as = append(as, a.Local)
		}
		fmt.Fprintf(&b, "  %s  %s\n", i.Name, strings.Join(as, " "))
	}
	if b.Len() == 0 {
		return ""
	}
	return "Interfaces with an address:\n" + b.String()
}

func runListenOn(c *cli.Ctx, a *cli.Args) int {
	secs, err := emergency.ParseFor(a.Str("for"))
	if err != nil {
		return c.Fail(cli.Errorf("%s", err.Error()))
	}
	req := emergency.Request{Iface: a.Str("INTERFACE"), Address: a.Str("address"), From: a.List("from"), Seconds: secs}
	// the refusals are made here, before the daemon is asked (the interface is read with c.Runner); the daemon resolves and checks again (Q-CLI-17)
	// The daemon gets the request as typed, not the filled one: it knows the WAN side and must apply the defaults itself.
	if _, _, err = emergency.Resolve(c.Ctx, c.Runner, nil, req); err != nil {
		return c.Fail(cli.Errorf("%s", err.Error()))
	}
	code, b, err := call(c, "POST", req)
	if err != nil {
		return c.Fail(err)
	}
	if code != 200 {
		return c.Fail(apiError(code, b))
	}
	var r struct {
		Status emergency.Status `json:"status"`
		Token  string           `json:"token"`
	}
	_ = json.Unmarshal(b, &r)
	st := r.Status
	c.Printf("Emergency listener open: https://%s:%d for %s, %d min left, on %s.\n", st.Address, st.Port, st.From, (st.SecondsLeft+59)/60, st.Iface)
	c.Printf("Token (scope apply). It is shown this once and kept nowhere; it stops working when the listener ends:\n\n  %s\n\n", r.Token)
	c.Println("Close it early with `dmzctl emergency off`. `dmzctl doctor` reports it as critical until then.")
	return 0
}

func runOff(c *cli.Ctx, _ *cli.Args) int {
	code, b, err := call(c, "DELETE", nil)
	if err != nil {
		return c.Fail(err)
	}
	if code != 200 {
		return c.Fail(apiError(code, b))
	}
	c.Println("Emergency listener closed; its rule, token and (if dmzd added it) address are removed.")
	return 0
}

func runStatus(c *cli.Ctx, _ *cli.Args) int {
	code, b, err := call(c, "GET", nil)
	if err != nil {
		return c.Fail(err)
	}
	if code != 200 {
		return c.Fail(apiError(code, b))
	}
	var st emergency.Status
	_ = json.Unmarshal(b, &st)
	if !st.Open {
		c.Println("no emergency listener is open")
		return 0
	}
	c.Printf("open: https://%s:%d on %s, source %s, %d min left (token age %d min; the token is not shown)\n", st.Address, st.Port, st.Iface, st.From, (st.SecondsLeft+59)/60, st.TokenAge/60)
	return 0
}
