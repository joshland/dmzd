// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// HookEvents builds the events of one Kea run_script invocation from its arguments and environment (`dmzd dns-hook <hook point>`): the single-lease
// hook points carry KEA_LEASE4_* (older Kea: LEASE4_*), leases4_committed a batch KEA_LEASES4_AT<i>_* with KEA_LEASES4_SIZE. A removal is forwarded
// even without a host name (it deletes by address); a lease without an address is dropped. Hostnames are forwarded raw: the zone rules run in the
// daemon (LEASED-SPEC 6, "Hook, dmz build").
func HookEvents(point string, env func(string) string) ([]Event, error) {
	switch point {
	case "lease4_committed", "lease4_renew", "lease4_release", "lease4_expire", "lease4_decline", "lease4_recover", "leases4_committed":
	default:
		return nil, fmt.Errorf("unsupported Kea hook point %q", point)
	}
	get := func(prefix, field string) string {
		if v := env("KEA_" + prefix + field); v != "" {
			return v
		}
		return env(prefix + field)
	}
	one := func(prefix string) (Event, bool) {
		ev := Event{Event: point, Hostname: get(prefix, "HOSTNAME"), Address: get(prefix, "ADDRESS"), MAC: get(prefix, "HWADDR")}
		ev.ValidLft, _ = strconv.ParseInt(get(prefix, "VALID_LIFETIME"), 10, 64)
		ev.CLTT, _ = strconv.ParseInt(get(prefix, "CLTT"), 10, 64)
		ev.State, _ = strconv.Atoi(get(prefix, "STATE"))
		return ev, ev.Address != ""
	}
	if point != "leases4_committed" {
		ev, ok := one("LEASE4_")
		if !ok {
			return nil, fmt.Errorf("hook %s: no lease address in the environment", point)
		}
		return []Event{ev}, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(get("LEASES4_", "SIZE")))
	if err != nil || n < 0 {
		return nil, fmt.Errorf("hook %s: no batch size", point)
	}
	if n > 4096 {
		return nil, fmt.Errorf("hook %s: batch of %d is too large", point, n)
	}
	var evs []Event
	for i := 0; i < n; i++ {
		if ev, ok := one(fmt.Sprintf("LEASES4_AT%d_", i)); ok {
			evs = append(evs, ev)
		}
	}
	return evs, nil
}

// SendHook delivers the events to the daemon with a deadline Kea can live with (2 s): the hook never blocks Kea for long, and a daemon that is down
// is repaired by the next reconcile.
func SendHook(sock string, evs []Event) error {
	if len(evs) == 0 {
		return nil
	}
	_, err := Call(sock, Request{Cmd: "event", Events: evs}, 2*time.Second)
	return err
}
