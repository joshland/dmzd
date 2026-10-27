// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
)

// Flaps is the flap state that survives a crash or a reboot (11.10.4, R-SW-15).
type Flaps struct {
	TBTimes    []float64
	TBFailed   int
	TBBlocked  *string
	WindowDone *int
}

// Dump is the flap state of the machine.
func (m *Machine) Dump() Flaps {
	f := Flaps{TBTimes: append([]float64(nil), m.TBTimes...), TBFailed: m.TBFailed}
	if m.TBBlocked != "" {
		s := m.TBBlocked
		f.TBBlocked = &s
	}
	if m.HasWindowDone {
		w := m.WindowDone
		f.WindowDone = &w
	}
	return f
}

// Empty is true when all four values are empty: the file is then removed (11.10.4).
func (f Flaps) Empty() bool {
	return len(f.TBTimes) == 0 && f.TBFailed == 0 && (f.TBBlocked == nil || *f.TBBlocked == "") && f.WindowDone == nil
}

// Equal compares two dumps (the guard saves only on a change).
func (f Flaps) Equal(g Flaps) bool { return f.JSON() == g.JSON() }

// JSON is the file content, as json.dumps writes it.
func (f Flaps) JSON() string {
	var bl, wd any
	if f.TBBlocked != nil {
		bl = *f.TBBlocked
	}
	if f.WindowDone != nil {
		wd = *f.WindowDone
	}
	t := f.TBTimes
	if t == nil {
		t = []float64{}
	}
	return pyEncode(obj{{"tb_times", t}, {"tb_failed", f.TBFailed}, {"tb_blocked", bl}, {"window_done", wd}})
}

func pyNumber(v any) (float64, error) {
	switch x := v.(type) {
	case json.Number:
		return x.Float64()
	case string:
		return strconv.ParseFloat(x, 64)
	case bool:
		if x {
			return 1, nil
		}
		return 0, nil
	}
	return 0, fmt.Errorf("not a number: %v", v)
}

func pyInt(v any) (int, error) {
	f, err := pyNumber(v)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, errors.New("not an integer")
	}
	return int(f), nil
}

// Load restores the flap state from the file content; the takebacks older than the period (or in the future) are forgotten. A document that is not
// JSON or has a bad shape is an error and changes nothing (11.10.4).
func (m *Machine) Load(data []byte, now float64) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var top any
	if err := dec.Decode(&top); err != nil {
		return err
	}
	d, ok := top.(map[string]any)
	if !ok {
		return errors.New("not a mapping")
	}
	var times []float64
	if l, ok := d["tb_times"]; ok {
		arr, ok := l.([]any)
		if !ok {
			return errors.New("tb_times")
		}
		for _, e := range arr {
			f, err := pyNumber(e)
			if err != nil {
				return err
			}
			times = append(times, f)
		}
	}
	failed := 0
	if v, ok := d["tb_failed"]; ok {
		var err error
		if failed, err = pyInt(v); err != nil {
			return err
		}
	}
	blocked := ""
	if v, ok := d["tb_blocked"]; ok && v != nil {
		s, ok := v.(string)
		if !ok {
			return errors.New("tb_blocked")
		}
		blocked = s
	}
	wd, hasWD := 0, false
	if v, ok := d["window_done"]; ok && v != nil {
		var err error
		if wd, err = pyInt(v); err != nil {
			return err
		}
		hasWD = true
	}
	m.TBTimes = nil
	for _, t := range times {
		if d := now - t; 0 <= d && d < float64(m.Period) {
			m.TBTimes = append(m.TBTimes, t)
		}
	}
	m.TBFailed, m.TBBlocked = max(0, failed), blocked
	m.WindowDone, m.HasWindowDone = wd, hasWD
	return nil
}
