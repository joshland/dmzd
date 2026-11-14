// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"net/netip"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

func testOverlay() *model.LinkOverlay {
	return &model.LinkOverlay{Iface: "wgha0", Port: 51910, Underlay: "ha0", PeerKey: "KEY=", PeerLL: netip.MustParseAddr("fe80::2")}
}

// TestOverlayEndpoint_QHA9: the endpoint is set once; the second apply (endpoint already live) and a node without overlay run no wg set.
func TestOverlayEndpoint_QHA9(t *testing.T) {
	var slept int
	overlaySleep = func(time.Duration) { slept++ }
	defer func() { overlaySleep = time.Sleep }()
	x := Extras{LinkOverlay: testOverlay()}

	e, _, run := newEnv(t, &plan.Plan{}, x, nil)
	run.On(`^ip link show dev wgha0`, Result{Code: 1}, Result{Code: 1}, Result{})
	run.On(`^wg show wgha0 endpoints`, Result{Stdout: "KEY=\t(none)\n"})
	r := apply(t, e)
	if got := run.Ran("wg set wgha0 peer KEY= endpoint [fe80::2%ha0]:51910"); len(got) != 1 {
		t.Errorf("wg set = %v", run.Log)
	}
	if slept != 2 {
		t.Errorf("waited %d times for the link, want 2", slept)
	}
	if len(r.Changes) == 0 {
		t.Errorf("no change reported")
	}

	for _, cur := range []string{"[fe80::2%ha0]:51910", "[fe80::2]:51910"} {
		e, _, run = newEnv(t, &plan.Plan{}, x, nil)
		run.On(`^ip link show dev wgha0`, Result{})
		run.On(`^wg show wgha0 endpoints`, Result{Stdout: "KEY=\t" + cur + "\n"})
		apply(t, e)
		if got := run.Ran("wg set"); len(got) != 0 {
			t.Errorf("second apply (%s) ran %v", cur, got)
		}
	}

	e, _, run = newEnv(t, &plan.Plan{}, x, nil)
	run.On(`^ip link show dev wgha0`, Result{})
	run.On(`^wg show wgha0 endpoints`, Result{Stdout: "KEY=\t[fe80::9%ha0]:51910\n"})
	apply(t, e)
	if len(run.Ran("wg set")) != 1 {
		t.Errorf("re-pair: %v", run.Log)
	}

	e, _, run = newEnv(t, &plan.Plan{}, Extras{}, nil)
	apply(t, e)
	if len(run.Ran("wg ")) != 0 {
		t.Errorf("wg without overlay: %v", run.Log)
	}
}

// TestOverlayAddress_RSW43_Report13: the apply waits (bounded) for the inner address before the dhcp and ha components start Kea and conntrackd on it, and a
// recreated device gets Kea and conntrackd restarted after the address is back.
func TestOverlayAddress_RSW43_Report13(t *testing.T) {
	var slept int
	overlaySleep = func(time.Duration) { slept++ }
	defer func() { overlaySleep = time.Sleep }()
	o := testOverlay()
	o.Self = netip.MustParseAddr("fdb6::1")
	x := Extras{LinkOverlay: o}

	e, _, run := newEnv(t, &plan.Plan{}, x, nil)
	e.overlayDropped = true
	run.On(`^ip link show dev wgha0`, Result{})
	run.On(`^ip -6 -o addr show dev wgha0 to fdb6::1/128`, Result{}, Result{}, Result{Stdout: "5: wgha0    inet6 fdb6::1/126 scope global\n"})
	run.On(`^wg show wgha0 endpoints`, Result{Stdout: "KEY=\t(none)\n"})
	apply(t, e)
	if slept != 2 {
		t.Errorf("waited %d times for the address, want 2", slept)
	}
	if got := run.Ran("systemctl try-restart kea-dhcp4.service conntrackd.service"); len(got) != 1 {
		t.Errorf("no restart after the recreated link: %v", run.Log)
	}

	// not recreated: waits for the address, restarts nothing
	e, _, run = newEnv(t, &plan.Plan{}, x, nil)
	run.On(`^ip link show dev wgha0`, Result{})
	run.On(`^ip -6 -o addr show dev wgha0 to fdb6::1/128`, Result{Stdout: "5: wgha0    inet6 fdb6::1/126 scope global\n"})
	run.On(`^wg show wgha0 endpoints`, Result{Stdout: "KEY=\t(none)\n"})
	apply(t, e)
	if got := run.Ran("systemctl try-restart kea-dhcp4.service conntrackd.service"); len(got) != 0 {
		t.Errorf("restart without a recreated link: %v", got)
	}
}
