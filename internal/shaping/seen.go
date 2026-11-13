// SPDX-License-Identifier: GPL-2.0-only

package shaping

import (
	"encoding/json"
	"sort"
	"time"
)

// The passive peak (R-CLI-50, Q-NET-5 item 2): the highest rate, per direction, that the WAN's interface counters showed between two samples, kept as one
// maximum per day for Window days. It is a lower bound of the line speed: a link that was never saturated never shows its ceiling. A sample is the
// average over the interval between two reads (the sampler timer runs every minute while the node shapes), so a one-second burst does not count.

// Window is how many days of daily maxima are kept.
const Window = 14

// MinInterval is the shortest interval between two samples that gives a rate.
const MinInterval = 10 * time.Second

// Day is the peak of one calendar day in bit/s.
type Day struct {
	Down int64 `json:"down"`
	Up   int64 `json:"up"`
}

// Seen is the state file (paths.ShapingSeen).
type Seen struct {
	Iface  string         `json:"iface"`
	LastTS int64          `json:"last_ts"`
	LastRx uint64         `json:"last_rx"`
	LastTx uint64         `json:"last_tx"`
	Days   map[string]Day `json:"days"`
}

// Parse reads the state file; anything unreadable is an empty state.
func Parse(b []byte) Seen {
	var s Seen
	if json.Unmarshal(b, &s) != nil {
		return Seen{}
	}
	return s
}

// JSON is the state file's text.
func (s Seen) JSON() []byte {
	b, _ := json.MarshalIndent(s, "", "  ")
	return append(b, '\n')
}

// Observe folds one read of the counters (bytes received and sent on iface) into the state. A counter that went down (a reboot or a re-created device)
// or a different interface starts over without a sample; a sample too close to the last one is ignored.
func Observe(s Seen, iface string, rx, tx uint64, now time.Time) Seen {
	if s.Days == nil {
		s.Days = map[string]Day{}
	}
	prev := s
	s.Iface, s.LastTS, s.LastRx, s.LastTx = iface, now.Unix(), rx, tx
	if prev.Iface != iface || prev.LastTS == 0 || rx < prev.LastRx || tx < prev.LastTx {
		return s.prune(now)
	}
	dt := now.Sub(time.Unix(prev.LastTS, 0))
	if dt < MinInterval {
		s.LastTS, s.LastRx, s.LastTx = prev.LastTS, prev.LastRx, prev.LastTx
		return s
	}
	down := int64(float64(rx-prev.LastRx) * 8 / dt.Seconds())
	up := int64(float64(tx-prev.LastTx) * 8 / dt.Seconds())
	key := now.UTC().Format("2006-01-02")
	d := s.Days[key]
	if down > d.Down {
		d.Down = down
	}
	if up > d.Up {
		d.Up = up
	}
	s.Days[key] = d
	return s.prune(now)
}

func (s Seen) prune(now time.Time) Seen {
	cut := now.UTC().AddDate(0, 0, -Window).Format("2006-01-02")
	for k := range s.Days {
		if k < cut {
			delete(s.Days, k)
		}
	}
	return s
}

// Peak is the highest daily maximum in the window, per direction, in bit/s; ok is false when no sample exists.
func (s Seen) Peak() (down, up int64, ok bool) {
	keys := make([]string, 0, len(s.Days))
	for k := range s.Days {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		d := s.Days[k]
		ok = true
		if d.Down > down {
			down = d.Down
		}
		if d.Up > up {
			up = d.Up
		}
	}
	return
}

// HumanRate prints a bit/s value the way a rate is configured: 450.0mbit.
func HumanRate(bps int64) string {
	switch {
	case bps >= 1_000_000_000:
		return fmtF(float64(bps)/1e9) + "gbit"
	case bps >= 1_000_000:
		return fmtF(float64(bps)/1e6) + "mbit"
	case bps >= 1_000:
		return fmtF(float64(bps)/1e3) + "kbit"
	}
	return fmtF(float64(bps)) + "bit"
}

func fmtF(f float64) string {
	b, _ := json.Marshal(float64(int64(f*10+0.5)) / 10)
	return string(b)
}
