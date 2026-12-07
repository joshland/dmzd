// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"errors"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/lldp"
)

// LLDPAnswer is the answer of GET /v1/lldp (read scope): the neighbours networkd has heard on this node, which the HA peer's `dmzctl doctor` compares with its
// own (R-LINK-16). The text of each is cleaned and bounded (R-LINK-11).
type LLDPAnswer struct {
	Neighbours []lldp.Neighbour `json:"neighbours"`
}

// LocalLLDP reads this node's neighbours with `networkctl lldp --json=short` (read-only, R-LINK-15).
func (s *Service) LocalLLDP(ctx context.Context) (*LLDPAnswer, error) {
	run := s.run
	if run == nil {
		run = apply.OSRunner{}
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	r := run.Run(cctx, apply.Cmd{Argv: []string{"networkctl", "lldp", "--json=short"}})
	if r.Err != nil || r.Code != 0 {
		msg := r.Stderr
		if r.Err != nil {
			msg = r.Err.Error()
		}
		return nil, errors.New("networkctl lldp: " + firstLine(msg))
	}
	ns, err := lldp.ParseNetworkctl([]byte(r.Stdout))
	if err != nil {
		return nil, err
	}
	if ns == nil {
		ns = []lldp.Neighbour{}
	}
	return &LLDPAnswer{Neighbours: ns}, nil
}

func firstLine(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			return s[:i]
		}
	}
	return s
}
