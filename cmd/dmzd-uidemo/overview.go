// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/overview"
)

// fakeHost is a pretend /proc and /sys under a folder, moved on by made-up traffic, so the landing view (R-API-27) is drawn by the daemon's own
// reader and history: only the numbers are invented. An hour is filled at the start, then a sample is taken every interval.
type fakeHost struct {
	root  string
	zones []overview.Zone
	rx    map[string]float64
	tx    map[string]float64
	busy  float64
	total float64
}

func newFakeHost(root string, doc []byte) (*fakeHost, error) {
	v, err := config.Parse(doc)
	if err != nil {
		return nil, err
	}
	m, err := model.Resolve(v)
	if err != nil {
		return nil, err
	}
	f := &fakeHost{root: root, zones: api.OverviewZones(m), rx: map[string]float64{}, tx: map[string]float64{}}
	err = f.write(map[string]string{
		"proc/mounts": "/dev/sda2 / ext4 rw 0 0\n/dev/sda1 /boot vfat rw 0 0\n/dev/sda3 /var/log ext4 rw 0 0\n",
		"proc/sys/net/netfilter/nf_conntrack_max": "262144\n",
	})
	return f, err
}

func (f *fakeHost) write(files map[string]string) error {
	for p, s := range files {
		full := filepath.Join(f.root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(full, []byte(s), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// step moves the counters on by dt seconds of traffic at time t: the WAN's download follows the day with bursts, and each network takes its share.
func (f *fakeHost) step(t time.Time, dt float64) error {
	day := 0.6 + 0.4*math.Sin(float64(t.Unix()%3600)/3600*2*math.Pi)
	burst := 1.0
	if rand.Float64() < 0.08 {
		burst = 3 + 4*rand.Float64()
	}
	down := 1.8e6 * day * burst * (0.7 + 0.6*rand.Float64()) // bytes per second from the internet
	up := 0.15 * down * (0.5 + rand.Float64())
	files := map[string]string{}
	lans := len(f.zones) - 1
	for i, z := range f.zones {
		var rx, tx float64
		if i == 0 {
			rx, tx = down, up
		} else {
			share := float64(lans-i+1) / float64(lans*(lans+1)/2) // the first network is the busiest
			rx, tx = up*share, down*share
		}
		f.rx[z.Iface] += rx * dt
		f.tx[z.Iface] += tx * dt
		base := "sys/class/net/" + z.Iface + "/statistics/"
		files[base+"rx_bytes"] = fmt.Sprintf("%d\n", uint64(f.rx[z.Iface]))
		files[base+"tx_bytes"] = fmt.Sprintf("%d\n", uint64(f.tx[z.Iface]))
	}
	jiffies := dt * 100 * 4 // four CPUs
	load := 0.04 + 0.05*day + 0.12*(burst-1)/6 + 0.03*rand.Float64()
	f.busy += jiffies * load
	f.total += jiffies
	idle := f.total - f.busy
	files["proc/stat"] = fmt.Sprintf("cpu  %d 0 %d %d 0 0 %d 0 0 0\n", uint64(f.busy*0.6), uint64(f.busy*0.3), uint64(idle), uint64(f.busy)-uint64(f.busy*0.6)-uint64(f.busy*0.3))
	used := 1.15e9 + 0.12e9*day + 0.02e9*rand.Float64()
	files["proc/meminfo"] = fmt.Sprintf("MemTotal:       %d kB\nMemAvailable:   %d kB\n", uint64(4<<30)/1024, uint64(4<<30-used)/1024)
	files["proc/sys/net/netfilter/nf_conntrack_count"] = fmt.Sprintf("%d\n", int(900+1400*day*burst/2+200*rand.Float64()))
	return f.write(files)
}

func (f *fakeHost) statfs(p string) (overview.Disk, error) {
	gb := uint64(1 << 30)
	switch p {
	case "/":
		return overview.Disk{Size: 30 * gb, Used: 8 * gb, Avail: 20 * gb}, nil
	case "/boot":
		return overview.Disk{Size: gb, Used: gb / 5, Avail: gb * 4 / 5}, nil
	case "/var/log":
		return overview.Disk{Size: 8 * gb, Used: 5 * gb, Avail: 3 * gb}, nil
	}
	return overview.Disk{}, os.ErrNotExist
}

// run fills the last hour, then samples every interval until ctx ends.
func (f *fakeHost) run(ctx context.Context, svc *api.Service) error {
	r := &overview.Reader{Root: f.root, Statfs: f.statfs}
	every := overview.DefaultEvery
	now := time.Now()
	for i := overview.DefaultCap - 1; i >= 0; i-- {
		t := now.Add(-time.Duration(i) * every)
		if err := f.step(t, every.Seconds()); err != nil {
			return err
		}
		svc.SampleOverview(r, t)
	}
	go func() {
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case t := <-tick.C:
				if f.step(t, every.Seconds()) == nil {
					svc.SampleOverview(r, t)
				}
			}
		}
	}()
	return nil
}
