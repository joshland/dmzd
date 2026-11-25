// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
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

// TestOverlayAddress_RSW43_Report59_ReconfiguresALostAddress: an apply that turns IPv6 off globally (all.disable_ipv6 0 -> 1, an HE tunnel removed) strips
// every IPv6 address, the overlay's inner one included, and networkd does not put it back on a link whose file did not change (rig run 815: Kea's restart
// failed on hosta). The apply asks networkd to reconfigure the overlay once when the address has not come back after 3 s, and reports it.
func TestOverlayAddress_RSW43_Report59_ReconfiguresALostAddress(t *testing.T) {
	overlaySleep = func(time.Duration) {}
	defer func() { overlaySleep = time.Sleep }()
	o := testOverlay()
	o.Self = netip.MustParseAddr("fdb6::1")
	x := Extras{LinkOverlay: o}
	have := Result{Stdout: "5: wgha0    inet6 fdb6::1/126 scope global\n"}

	e, _, run := newEnv(t, &plan.Plan{}, x, nil)
	run.On(`^ip link show dev wgha0`, Result{})
	run.On(`^ip -6 -o addr show dev wgha0 to fdb6::1/128`, Result{}, Result{}, Result{}, Result{}, have)
	run.On(`^wg show wgha0 endpoints`, Result{Stdout: "KEY=\t(none)\n"})
	r := apply(t, e)
	if got := run.Ran("networkctl reconfigure wgha0"); len(got) != 1 {
		t.Fatalf("reconfigure = %v, want once: %v", got, run.Log)
	}
	found := false
	for _, c := range r.Changes {
		found = found || strings.Contains(c, "reconfigured wgha0")
	}
	if !found {
		t.Errorf("the repair is not reported: %v", r.Changes)
	}

	// present at once: nothing is reconfigured
	e, _, run = newEnv(t, &plan.Plan{}, x, nil)
	run.On(`^ip link show dev wgha0`, Result{})
	run.On(`^ip -6 -o addr show dev wgha0 to fdb6::1/128`, have)
	run.On(`^wg show wgha0 endpoints`, Result{Stdout: "KEY=\t(none)\n"})
	apply(t, e)
	if got := run.Ran("networkctl reconfigure"); len(got) != 0 {
		t.Errorf("reconfigure with the address present: %v", got)
	}

	// never back: one reconfigure, then the bounded wait ends with the warning
	e, _, run = newEnv(t, &plan.Plan{}, x, nil)
	run.On(`^ip link show dev wgha0`, Result{})
	run.On(`^ip -6 -o addr show dev wgha0 to fdb6::1/128`, Result{})
	run.On(`^wg show wgha0 endpoints`, Result{Stdout: "KEY=\t(none)\n"})
	apply(t, e)
	if got := run.Ran("networkctl reconfigure wgha0"); len(got) != 1 {
		t.Errorf("reconfigure = %v, want once", got)
	}
}

// TestStaleKeaOverlayDropin_RAPPLY41_Report14: a leftover Kea overlay drop-in is removed and systemd reloaded BEFORE Kea is started or restarted (step 16),
// not with the other stale files at step 24: a drop-in that waits 60 s for an address wgha0 no longer has failed that start (rig runs 323 to 345).
func TestStaleKeaOverlayDropin_RAPPLY41_Report14(t *testing.T) {
	p := &plan.Plan{}
	p.AddService("kea-dhcp4.service", "dhcp", true, "started")
	p.OwnQuiet(paths.KeaOverlayDropin)
	fsys := NewMemFS()
	fsys.Put(paths.KeaOverlayDropin, "[Service]\nExecStartPre=/bin/false\n", 0o644)
	e, fsys, run := newEnvOn(t, fsys, p, Extras{}, nil)
	apply(t, e)
	if _, ok := fsys.Content(paths.KeaOverlayDropin); ok {
		t.Fatal("the leftover drop-in is still there")
	}
	reload, start := -1, -1
	for i, c := range run.Log {
		if reload < 0 && strings.Contains(c, "systemctl daemon-reload") {
			reload = i
		}
		if start < 0 && strings.HasPrefix(c, "systemctl") && strings.Contains(c, "kea-dhcp4") && (strings.Contains(c, " start ") || strings.Contains(c, " restart ")) {
			start = i
		}
	}
	if reload < 0 || start < 0 || reload > start {
		t.Errorf("daemon-reload at %d must come before Kea's start at %d: %v", reload, start, run.Log)
	}
	// a document that renders the drop-in keeps it
	p2 := &plan.Plan{}
	p2.OwnQuiet(paths.KeaOverlayDropin)
	p2.AddFile(paths.KeaOverlayDropin, "[Service]\nRestart=on-failure\n")
	e, fsys, _ = newEnv(t, p2, Extras{}, nil)
	apply(t, e)
	if _, ok := fsys.Content(paths.KeaOverlayDropin); !ok {
		t.Error("a rendered drop-in was removed")
	}
}
