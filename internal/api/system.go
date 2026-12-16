// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// SystemPath is the System tab's read (R-API-28, Q-WEB-16): the box's clock, the TZ it gives its programs and whether chrony is synchronised.
const SystemPath = "/v1/system"

// SystemView is the reply of GET /v1/system.
type SystemView struct {
	Hostname string    `json:"hostname"`
	Now      time.Time `json:"now"` // the box's clock, UTC
	TZ       string    `json:"tz"`  // time.tz or its default (R-TIME-17)
	// LocalZone is the zone the box's /etc/localtime names: the TZ when time.tz is not set (Q-TIME-2); "" for none
	LocalZone string    `json:"local_zone,omitempty"`
	Clock     ClockView `json:"clock"`
}

// ClockView is chrony's view of the clock, from `chronyc -c tracking`; Error says why it is not known.
type ClockView struct {
	Synchronised bool    `json:"synchronised"`
	Source       string  `json:"source,omitempty"`
	Stratum      int     `json:"stratum,omitempty"`
	Offset       float64 `json:"offset_seconds"`
	Error        string  `json:"error,omitempty"`
}

// chronyLocal is the reference id chrony reports when it serves its own clock (the orphan fallback, R-TIME-4).
const chronyLocal = "7F7F0101"

// clockOf reads one `chronyc -c tracking` line: refid, name, stratum, ref time, system time offset, ..., leap status at index 13.
func clockOf(tracking string) ClockView {
	f := strings.Split(strings.TrimSpace(tracking), ",")
	if len(f) < 14 {
		return ClockView{Error: "chrony gave no reading"}
	}
	st, _ := strconv.Atoi(f[2])
	off, _ := strconv.ParseFloat(f[4], 64)
	c := ClockView{Source: f[1], Stratum: st, Offset: off}
	c.Synchronised = st > 0 && !strings.EqualFold(f[13], "Not synchronised") && !strings.EqualFold(f[0], chronyLocal)
	if !c.Synchronised {
		c.Source = ""
	}
	return c
}

func (s *Service) statusRunner() apply.Runner {
	if s.StatusRunner != nil {
		return s.StatusRunner
	}
	if s.run != nil {
		return s.run
	}
	return apply.OSRunner{}
}

// System is GET /v1/system.
func (s *Service) System(ctx context.Context) (*SystemView, error) {
	m, err := s.currentModel()
	if err != nil {
		return nil, err
	}
	distro.Attach(m, func(p string) string { return paths.RP(s.Root, p) }) // the box's own zone (Q-TIME-2)
	v := &SystemView{Hostname: m.Hostname, Now: time.Now().UTC(), TZ: m.TZ(), LocalZone: m.LocalZone}
	if m.Time == nil {
		v.Clock = ClockView{Error: "the time service is a schema 2 feature (R-TIME-1)"}
		return v, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r := s.statusRunner().Run(ctx, apply.Cmd{Argv: []string{"chronyc", "-c", "tracking"}})
	if !r.OK() {
		v.Clock = ClockView{Error: "chrony does not answer: " + strings.TrimSpace(r.Stderr)}
		return v, nil
	}
	v.Clock = clockOf(r.Stdout)
	return v, nil
}

func systemRoutes(mux *router, s *Service, reply func(http.ResponseWriter, int, any), fail func(http.ResponseWriter, error)) {
	mux.HandleFunc("GET "+SystemPath, func(w http.ResponseWriter, r *http.Request) { // R-API-28: scope read
		v, err := s.System(r.Context())
		if err != nil {
			fail(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		reply(w, 200, v)
	})
}
