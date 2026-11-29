// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// R-ALERT-9 (Q-ALERT-2): the daemon checks the boot once, after systemd no longer says it is starting; the findings then fire through the engine for the
// rest of the boot, and /metrics carries the stages and one dmz_boot_finding per boot alert id.
func TestCheckBoot_RALERT9_WaitsThenFeedsAlertsAndMetrics(t *testing.T) {
	BootPoll, BootSettle, BootWaitMax = time.Millisecond, time.Millisecond, time.Second
	t.Cleanup(func() { BootPoll, BootWaitMax, BootSettle = 10*time.Second, 5*time.Minute, 30*time.Second })
	s, _ := newService(t)
	run := &apply.FakeRunner{}
	states := []apply.Result{{Stdout: "starting\n", Code: 1}, {Stdout: "starting\n", Code: 1}, {Stdout: "degraded\n", Code: 1}}
	run.On(`^systemctl is-system-running$`, states...)
	run.On(`^journalctl -b 0 `, apply.Result{Stdout: strings.Join([]string{
		`{"MESSAGE_ID":"7d4958e842da4a758f6c1cdc7b36dcc5","UNIT":"systemd-networkd.service","__MONOTONIC_TIMESTAMP":"5000000"}`,
		`{"MESSAGE_ID":"39f53479d3a045ac8e11786248231fbf","UNIT":"systemd-networkd.service","__MONOTONIC_TIMESTAMP":"5200000"}`,
		`{"MESSAGE_ID":"39f53479d3a045ac8e11786248231fbf","UNIT":"network-online.target","__MONOTONIC_TIMESTAMP":"6000000"}`,
		`{"MESSAGE_ID":"be02cf6855d2428ba40df7e9d022f03d","UNIT":"kea-dhcp4.service","__MONOTONIC_TIMESTAMP":"7000000"}`,
		`{"MESSAGE_ID":"b07a249cd024414a82dd00cd181378ff","MESSAGE":"Startup finished in 2s (kernel) + 8s (userspace) = 10s.","__MONOTONIC_TIMESTAMP":"10000000"}`,
	}, "\n")})
	run.On(`^systemd-detect-virt$`, apply.Result{Stdout: "kvm\n"})
	s.Observe(run, t.TempDir(), "node-a")
	if got := s.bootRule()(nil, nil); len(got) != 0 || s.bootSamples() != nil {
		t.Fatalf("before the check: %+v", got)
	}
	s.CheckBoot(context.Background(), run, time.Time{})
	if n := len(run.Ran("is-system-running")); n != 3 {
		t.Fatalf("polled %d times, want 3 (until it was no longer starting)", n)
	}
	got := s.bootRule()(nil, nil)
	if len(got) != 1 || got[0].ID != "AL-BOOT-4" || got[0].Subject != "kea-dhcp4.service" || got[0].Severity != "critical" {
		t.Fatalf("want AL-BOOT-4 for kea-dhcp4.service: %+v", got)
	}
	sn := s.Collect(context.Background())
	text := sn.Text()
	for _, want := range []string{`dmz_boot_seconds{stage="online_after_networkd"} 1`, `dmz_boot_finding{id="AL-BOOT-4"} 1`, `dmz_boot_finding{id="AL-BOOT-1"} 0`,
		`dmz_alert_firing{id="AL-BOOT-4",severity="critical",subject="kea-dhcp4.service"} 1`} {
		if !strings.Contains(text, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}
