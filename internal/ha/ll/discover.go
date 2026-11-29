// SPDX-License-Identifier: GPL-2.0-only

package ll

import (
	"context"
	"errors"
	"fmt"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
)

// Peer is what discovery learned from a valid hello and a verified reveal (Q-HA-10, Q-HA-20).
type Peer struct {
	Node  string
	LL    string        // the peer's link-local address
	Key   string        // its pair public key, as revealed (it opened the commitment)
	Share pairing.Share // the revealed key and nonce: the other input of the confirmation code
}

// Discover is the first half of `dmzctl ha pair`: the commit-then-reveal exchange (Q-HA-20, R-SW-38). On tr it sends hellos and, every tick, this node's
// commitment (cfg.Pub, cfg.Nonce); once the peer's commitment is held it also sends this node's reveal, never before. It returns when the peer's reveal
// has opened the peer's commitment, within the given time. The hello is signed with the pair's sync key (cfg.Key), so only a holder of that key can
// answer; the key is then confirmed by the admin through the code (Q-HA-10). A configured pin is ignored here: a re-pair has to see the new key. A reveal
// that does not open its commitment, or a changed commitment, ends the exchange at once. A peer that advertises a key but never commits runs pairing
// version 1 and is refused: the two cannot pair. Time passes in real time (the transport blocks in Recv).
func Discover(tr Transport, cfg Config, within time.Duration) (Peer, error) {
	cfg.Pin = ""
	p := NewPath(cfg)
	deadline := time.Now().Add(within)
	for {
		if err := p.Step(tr); err != nil {
			return Peer{}, err
		}
		if err := p.sendPair(tr); err != nil {
			return Peer{}, err
		}
		for i := 0; i < 2; i++ {
			if err := p.Pump(tr, p.cfg.Interval/2); err != nil {
				return Peer{}, err
			}
			if err := p.PairErr(); err != nil {
				return Peer{}, err
			}
			if sh, ok := p.PeerShare(); ok {
				// the peer's commitment is held now, so this node's reveal may go: send it before returning, or a peer that started first and opened
				// everything in one pump would wait for a reveal this node never sent from here (report-73)
				_ = p.sendPair(tr)
				p.mu.Lock()
				defer p.mu.Unlock()
				if p.peerPub != "" && p.peerPub != sh.Pub {
					return Peer{}, errors.New("the peer's hello advertises another key than the one it revealed: refused (Q-HA-20)")
				}
				return Peer{Node: p.peerNode, LL: p.peerLL, Key: sh.Pub, Share: sh}, nil
			}
		}
		if time.Now().After(deadline) {
			p.mu.Lock()
			defer p.mu.Unlock()
			switch {
			case p.peerLL == "":
				return Peer{}, errors.New("no peer answered on the HA link (is the peer up, on the same link, with the same ha.vrid and the same sync key?)")
			case p.peerPub == "" && p.peerCommit == "":
				return Peer{}, errors.New("the peer answered but advertises no pair key (is it running a dmzd that has `dmzctl ha pair`?)")
			case p.peerCommit == "":
				return Peer{}, fmt.Errorf("the peer advertises a key but does not commit to it: it runs pairing protocol 1, this node speaks protocol %d and the two cannot pair (Q-HA-20); upgrade the peer", pairing.PairVersion)
			}
			return Peer{}, errors.New("the peer committed but never revealed its key (is `dmzctl ha pair` still running on it?)")
		}
	}
}

// sendPair sends this node's commitment and, once the peer's is held, its reveal: to the peer's address when known, else to the all-nodes group.
func (p *Path) sendPair(tr Transport) error {
	p.mu.Lock()
	to, committed := p.peerLL, p.peerCommit != ""
	p.mu.Unlock()
	if err := tr.Send(to, p.PairCommit()); err != nil {
		return err
	}
	if committed {
		return tr.Send(to, p.PairReveal())
	}
	return nil
}

// Announce sends a hello every cfg.Interval until ctx ends, so the other node can still find this one while this node waits for its admin to confirm the
// code (Q-HA-10), and, after Discover, this node's commitment and reveal with it: a datagram is not acknowledged, so the peer gets them again every
// interval until it has finished (the caller keeps it running for at least Linger, report-73). It uses its own boot id, one above cfg.Boot, so its sequence numbers never collide with those Discover sent.
func Announce(ctx context.Context, tr Transport, cfg Config) {
	cfg.Boot++
	p := NewPath(cfg)
	tick := time.NewTicker(p.cfg.Interval)
	defer tick.Stop()
	for {
		_ = tr.Send("", p.Hello())
		if cfg.Nonce != nil { // Discover returned: the peer's commitment is held and its reveal verified, so both of ours may go (Q-HA-20)
			_ = tr.Send("", p.PairCommit())
			_ = tr.Send("", p.PairReveal())
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Linger is how long `dmzctl ha pair` keeps announcing after Discover returned, however fast the admin (or --yes) answers: the reveal is repeated every
// interval, so a peer still inside its own Discover gets it even when a datagram or two are lost (report-73: with --yes the first node stopped within
// milliseconds and the peer waited its whole timeout for a reveal that had gone out once).
func Linger(interval time.Duration) time.Duration {
	if interval <= 0 {
		interval = DefaultInterval
	}
	return 3*interval + 2*time.Second
}
