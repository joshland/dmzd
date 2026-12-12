// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/garp"
)

// wanV4 is the global IPv4 addresses on dev now (`ip -j -4 addr show dev <dev>`); nil when it cannot be read.
func (e *Engine) wanV4(ctx context.Context, dev string) map[netip.Addr]bool {
	r := e.run(ctx, "ip", "-j", "-4", "addr", "show", "dev", dev)
	if !r.OK() {
		return nil
	}
	var links []struct {
		AddrInfo []struct {
			Local string `json:"local"`
			Scope string `json:"scope"`
		} `json:"addr_info"`
	}
	if json.Unmarshal([]byte(r.Stdout), &links) != nil {
		return nil
	}
	out := map[netip.Addr]bool{}
	for _, l := range links {
		for _, a := range l.AddrInfo {
			if p, err := netip.ParseAddr(a.Local); err == nil && a.Scope == "global" {
				out[p] = true
			}
		}
	}
	return out
}

// wanBeforeStep is R-NET-15's first half: before the network files converge, it notes which addresses to announce the WAN holds already.
func (e *Engine) wanBeforeStep(ctx context.Context) {
	x := e.in.Extras
	if !e.live() || x.Wan == "" || len(x.WanAnnounce) == 0 {
		return
	}
	e.wanBefore = e.wanV4(ctx, x.Wan)
	if e.wanBefore == nil {
		e.wanBefore = map[netip.Addr]bool{}
	}
}

// wanAnnounceStep is R-NET-15 (Q-NET-10): every static WAN IPv4 address this apply added is announced with gratuitous ARP, three rounds a second apart, so
// that a router that cached it at another box's MAC (a cutover, a replaced box, a secondary moved) forgets that MAC at once. networkd adds the addresses a
// moment after its reload: the step waits up to 5 s for them and announces the ones that are there. A send that fails is a note, never the apply's failure.
func (e *Engine) wanAnnounceStep(ctx context.Context) {
	x := e.in.Extras
	if e.wanBefore == nil {
		return
	}
	var want []netip.Addr
	for _, a := range x.WanAnnounce {
		if !e.wanBefore[a] {
			want = append(want, a)
		}
	}
	if len(want) == 0 {
		return
	}
	var have map[netip.Addr]bool
	for i := 0; i < 11; i++ {
		have = e.wanV4(ctx, x.Wan)
		all := true
		for _, a := range want {
			all = all && have[a]
		}
		if all {
			break
		}
		if i < 10 {
			Sleep(500 * time.Millisecond)
		}
	}
	var now, missing []string
	var send []netip.Addr
	for _, a := range want {
		if have[a] {
			send = append(send, a)
			now = append(now, a.String())
		} else {
			missing = append(missing, a.String())
		}
	}
	if len(missing) > 0 {
		e.say("WAN address(es) %s not on %s after 5 s: not announced", strings.Join(missing, ", "), x.Wan)
	}
	if len(send) == 0 {
		return
	}
	ann := e.Announce
	if ann == nil {
		ann = func(ctx context.Context, dev string, addrs []netip.Addr) []error {
			return garp.Announce(ctx, dev, addrs, garp.Send, garp.Sleep)
		}
	}
	for _, err := range ann(ctx, x.Wan, send) {
		e.say("%v", err)
	}
	e.report.change("announced %s on %s with gratuitous ARP (R-NET-15)", strings.Join(now, ", "), x.Wan)
}
