// SPDX-License-Identifier: GPL-2.0-only

package garp

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"time"
)

// Target is what the carrier watch announces: the WAN device and its static addresses (model.AnnounceAddrs); an empty Dev or no addresses is nothing.
type Target struct {
	Dev   string
	Addrs []netip.Addr
}

// Carrier reads /sys/class/net/<dev>/carrier under root: true when the link has carrier, false when not or when it cannot be read.
func Carrier(root, dev string) bool {
	b, err := os.ReadFile(root + "/sys/class/net/" + dev + "/carrier")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// Watch is R-NET-15's second half (Q-NET-10): every second it reads the WAN's carrier, and when the carrier comes up, or is up when the watch starts or
// the target changes, it announces the target's addresses (announce runs in its own goroutine, so a slow send never holds the watch back). The target is
// read again every refresh (the configuration may change); a target with no addresses is watched for nothing.
func Watch(ctx context.Context, target func() Target, carrier func(dev string) bool, announce func(ctx context.Context, t Target), tick, refresh time.Duration) {
	var t Target
	var read time.Time
	up, known := false, false
	k := time.NewTicker(tick)
	defer k.Stop()
	for {
		if read.IsZero() || time.Since(read) >= refresh {
			n := target()
			if n.Dev != t.Dev || !sameAddrs(n.Addrs, t.Addrs) {
				t, known = n, false
			}
			read = time.Now()
		}
		if t.Dev != "" && len(t.Addrs) > 0 {
			now := carrier(t.Dev)
			if now && (!known || !up) {
				go announce(ctx, t)
			}
			up, known = now, true
		}
		select {
		case <-ctx.Done():
			return
		case <-k.C:
		}
	}
}

func sameAddrs(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
