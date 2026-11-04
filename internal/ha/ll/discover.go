// SPDX-License-Identifier: GPL-2.0-only

package ll

import (
	"context"
	"errors"
	"time"
)

// Peer is what discovery learned from a valid hello (Q-HA-10).
type Peer struct {
	Node string
	LL   string // the peer's link-local address
	Key  string // its advertised pair public key
}

// Discover is the first half of `dmzctl ha pair`: it sends hellos on tr and waits up to within for a valid hello of the peer that carries a pair key.
// The hello is signed with the pair's sync key (cfg.Key), so only a holder of that key can answer; the key it advertises is then confirmed by the admin
// (Q-HA-10). A configured pin is ignored here: a re-pair has to see the new key. Time passes in real time (the transport blocks in Recv).
func Discover(tr Transport, cfg Config, within time.Duration) (Peer, error) {
	cfg.Pin = ""
	p := NewPath(cfg)
	deadline := time.Now().Add(within)
	for {
		if err := p.Step(tr); err != nil {
			return Peer{}, err
		}
		for i := 0; i < 2; i++ {
			if err := p.Pump(tr, p.cfg.Interval/2); err != nil {
				return Peer{}, err
			}
			if k := p.PeerKey(); k != "" {
				p.mu.Lock()
				defer p.mu.Unlock()
				return Peer{Node: p.peerNode, LL: p.peerLL, Key: k}, nil
			}
		}
		if time.Now().After(deadline) {
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.peerLL != "" {
				return Peer{}, errors.New("the peer answered but advertises no pair key (is it running a dmzd that has `dmzctl ha pair`?)")
			}
			return Peer{}, errors.New("no peer answered on the HA link (is the peer up, on the same link, with the same ha.vrid and the same sync key?)")
		}
	}
}

// Announce sends a hello every cfg.Interval until ctx ends, so the other node can still find this one while this node waits for its admin to confirm the
// code (Q-HA-10). It uses its own boot id, one above cfg.Boot, so its sequence numbers never collide with those Discover sent.
func Announce(ctx context.Context, tr Transport, cfg Config) {
	cfg.Boot++
	p := NewPath(cfg)
	tick := time.NewTicker(p.cfg.Interval)
	defer tick.Stop()
	for {
		_ = tr.Send("", p.Hello())
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
