// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/boothealth"
	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
)

// The boot check's timing (R-ALERT-9): it waits until systemd no longer says the boot is starting, or BootWaitMax after the daemon started, whichever comes
// first, then BootSettle for the late units.
var (
	BootPoll    = 10 * time.Second
	BootWaitMax = 5 * time.Minute
	BootSettle  = 30 * time.Second
)

// bootState is the report of the current boot, kept in memory for the alert rule and the metrics.
type bootState struct {
	mu sync.Mutex
	r  *boothealth.Report
}

func (b *bootState) get() *boothealth.Report {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.r
}

func (b *bootState) set(r *boothealth.Report) {
	b.mu.Lock()
	b.r = r
	b.mu.Unlock()
}

// Boot is the current boot's report, nil until the check has run.
func (s *Service) Boot() *boothealth.Report { return s.boot.get() }

// CheckBoot runs the boot check once (R-ALERT-9, Q-ALERT-2): it waits for the boot to finish, reads it and keeps the report, which the alert rule and
// /metrics serve from memory until the daemon stops. A daemon restarted later in the same boot judges the same startup again: the read is bounded to it.
func (s *Service) CheckBoot(ctx context.Context, run apply.Runner, bootTime time.Time) {
	deadline := time.Now().Add(BootWaitMax)
	for boothealth.Starting(ctx, run) && time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(BootPoll):
		}
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(BootSettle):
	}
	s.boot.set(boothealth.Scan(ctx, run, bootTime))
}

// BootTime is the boot's start from /proc/stat (btime); the zero time when it cannot be read (the scan then reads the whole boot).
func BootTime() time.Time {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(ln, "btime "); ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return time.Unix(n, 0)
			}
		}
	}
	return time.Time{}
}

// bootRule is AL-BOOT-1 to 7: the findings of this boot, on every collection, so each stays firing until the next boot.
func (s *Service) bootRule() alerts.Rule {
	return func(cur, prev *metrics.Snapshot) []alerts.Cond { return s.boot.get().Conds() }
}

// bootSamples are dmz_boot_seconds{stage} and dmz_boot_finding{id} (R-ALERT-9); none until the check has run.
func (s *Service) bootSamples() []metrics.Sample {
	r := s.boot.get()
	if r == nil {
		return nil
	}
	var out []metrics.Sample
	for _, st := range []string{"kernel", "userspace", "pre_networkd", "online_after_networkd", "total"} {
		if v, ok := r.Stages[st]; ok {
			out = append(out, metrics.Sample{Name: "dmz_boot_seconds", Labels: []metrics.Label{{K: "stage", V: st}}, Value: v})
		}
	}
	for _, id := range boothealth.IDs {
		v := 0.0
		if r.Fired(id) {
			v = 1
		}
		out = append(out, metrics.Sample{Name: "dmz_boot_finding", Labels: []metrics.Label{{K: "id", V: id}}, Value: v})
	}
	return out
}
