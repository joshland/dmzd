// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	coreha "git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/sealflag"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// `dmzctl ha pair` (Q-HA-10, option B; docs/dev/design/ha-linklocal.md step 6): compare and confirm. Both nodes run it. Each finds the other by a hello on the HA
// link, prints both key fingerprints and a six-digit code derived from both public keys and both nonces (commit then reveal, R-SW-38), and asks the admin to check that the other console shows the same code.
// A yes stores the peer's key as the pin (/var/lib/dmz/ha/peer.json). The same command re-pairs (new NIC, new keys) and the change is logged.

// OpenLL opens the link-local transport of an interface; tests replace it.
var OpenLL = func(iface string) (ll.Transport, error) { return ll.OpenSock(iface, ll.DefaultPort, 10*time.Second) }

// PairInterval is the pairing exchange's tick (0: ll.DefaultInterval) and PairLinger how long this node keeps announcing after it found the peer, however
// fast the confirm (0: ll.Linger of the tick, report-73); tests shorten both.
var PairInterval, PairLinger time.Duration

// PairRand is the entropy of a new pair key; tests replace it.
var PairRand io.Reader = rand.Reader

func pairSpec() *cli.Spec {
	return &cli.Spec{
		Name: "pair", Help: "link-local HA: find the peer, compare a code on both consoles, pin its key",
		Desc: "Run it on both nodes at about the same time. Each prints the peer's key fingerprint and a six-digit code; the codes must be equal on both consoles. " +
			"Answer y only then. The pin is stored in " + paths.HAPeerPin + " (ha.peer_key in node.yml pins without the compare step and wins). Until a " +
			"peer is pinned the heartbeat works but no key-bearing state is accepted. Running it again re-pairs, and the change is logged to " + paths.HAPairLog + ". " +
			"The pair socket is the heartbeat's: stop dmz-ha-guard while pairing if it holds the port.",
		Flags: []*cli.Flag{
			{Names: []string{"--yes", "-y"}, Dest: "yes", Kind: cli.Bool, Help: "do not ask (tests and automation only: this skips the check that makes the pin trustworthy)"},
			{Names: []string{"--show-key"}, Dest: "show-key", Kind: cli.Bool, Help: "print this node's pair public key (for ha.peer_key on the peer) and stop"},
			{Names: []string{"--timeout"}, Dest: "timeout", Kind: cli.Int, Default: "120", Help: "seconds to wait for the peer's hello"},
		},
		Run: runPair,
	}
}

func runPair(c *cli.Ctx, a *cli.Args) int {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	switch {
	case m.Ha == nil:
		return c.Failf("ha pair is for an HA pair: this config has no ha section (Q-HA-22: every pair uses the link-local transport)")
	case m.Ha.SyncKeyFile == "":
		return c.Failf("pairing needs ha.sync_key_file: its key signs the hello (Q-HA-9, Q-HA-18)")
	}
	syncKey, kerr := secretfiles.Read(c.RP(m.Ha.SyncKeyFile), secretfiles.Policy{}) // R-SEC-16
	if kerr != nil && !errors.Is(kerr, os.ErrNotExist) && !strings.HasSuffix(kerr.Error(), " is empty") {
		return c.Failf("%v", kerr)
	}
	if len(syncKey) < coreha.MinKey {
		return c.Failf("%s is missing or shorter than %d bytes: bootstrap the pair first (dmzctl bootstrap)", m.Ha.SyncKeyFile, coreha.MinKey)
	}
	_, pub, created, err := pairing.LoadOrCreateKey(c.RP(paths.HAPairKey), PairRand)
	if err != nil {
		return c.Fail(err)
	}
	if created {
		c.Printf("made this node's pair key (%s, mode 0600)\n", paths.HAPairKey)
	}
	if a.Bool("show-key") {
		c.Println(pub)
		return 0
	}
	stored := pairing.LoadPin(c.RP(paths.HAPeerPin))
	iface := m.Ha.Link.Name
	tr, err := OpenLL(iface)
	if err != nil {
		return c.Failf("cannot open the link-local socket on %s: %v", iface, err)
	}
	nonce, err := pairing.NewNonce(PairRand) // R-SW-38: fresh for every run, never stored
	if err != nil {
		_ = tr.Close()
		return c.Fail(err)
	}
	cfg := ll.Config{Key: syncKey, Node: m.Hostname, Pair: fmt.Sprint(m.Ha.Vrid), Iface: iface, Pub: pub, Nonce: nonce, Boot: uint64(c.Now().UnixNano()),
		Interval: PairInterval}
	c.Printf("looking for the peer on %s (up to %d s)...\n", iface, a.Int("timeout"))
	peer, err := ll.Discover(tr, cfg, time.Duration(a.Int("timeout"))*time.Second)
	if err != nil {
		_ = tr.Close()
		return c.Fail(err)
	}
	// keep announcing while the admin compares, so the other node can still find this one, and for at least the linger: with --yes the confirm takes
	// milliseconds, and a peer still inside its own Discover needs this node's reveal (report-73)
	actx, stop := context.WithCancel(c.Ctx)
	done := make(chan struct{})
	go func() { ll.Announce(actx, tr, cfg); close(done) }()
	until := time.Now().Add(linger())
	defer func() {
		if rest := time.Until(until); rest > 0 {
			select {
			case <-time.After(rest):
			case <-c.Ctx.Done():
			}
		}
		stop()
		<-done
		_ = tr.Close()
	}()

	return confirmPin(c, a, m, pairing.Share{Pub: pub, Nonce: nonce}, peer, stored)
}

func linger() time.Duration {
	if PairLinger > 0 {
		return PairLinger
	}
	return ll.Linger(PairInterval)
}

func confirmPin(c *cli.Ctx, a *cli.Args, m *model.Model, own pairing.Share, peer ll.Peer, stored *pairing.Pin) int {
	pub := own.Pub
	code := pairing.Code(own, peer.Share)
	c.Printf("peer          %s (%s)\n", peer.Node, peer.LL)
	c.Printf("peer key      %s\n", pairing.Fingerprint(peer.Key))
	c.Printf("this node key %s\n", pairing.Fingerprint(pub))
	c.Printf("code          %s\n", code)
	pin := pairing.Pin{Peer: peer.Key, At: c.Now().Unix(), Code: code, Local: pub, Source: pairing.SourceConfirmed, LL: strings.SplitN(peer.LL, "%", 2)[0]}
	action := "pair"
	if stored != nil {
		action, pin.Prev = "re-pair", stored.Peer
	}
	switch {
	case m.Ha.PeerKey != "" && m.Ha.PeerKey != peer.Key:
		pairLog(c, "REFUSED: the peer on "+m.Ha.Link.Name+" advertises "+pairing.Fingerprint(peer.Key)+" but ha.peer_key pins "+pairing.Fingerprint(m.Ha.PeerKey))
		return c.Failf("REFUSED: the peer advertises %s but ha.peer_key in node.yml pins %s. Either this is not your peer (a wrong host on the link), or "+
			"the peer's key changed: fix ha.peer_key (the peer prints its key with `dmzctl ha pair --show-key`)", pairing.Fingerprint(peer.Key), pairing.Fingerprint(m.Ha.PeerKey))
	case m.Ha.PeerKey != "":
		pin.Source, action = pairing.SourceConfig, "pin (ha.peer_key)"
		c.Println("the peer's key equals ha.peer_key of node.yml: nothing to compare")
	case stored != nil && stored.Peer == peer.Key && stored.LL != pin.LL:
		pin = *stored
		pin.LL = strings.SplitN(peer.LL, "%", 2)[0]
		action = "refresh the peer's link-local address of"
	case stored != nil && stored.Peer == peer.Key:
		c.Printf("already pinned (since %s): nothing to do\n", time.Unix(stored.At, 0).Format("2006-01-02 15:04:05"))
		return 0
	default:
		if stored != nil {
			if err := sealflag.Refuse(c.RP(paths.HASealFile), "ha pair replacing the pinned peer key"); err != nil { // R-HA-53
				pairLog(c, "REFUSED: re-pair on "+m.Ha.Link.Name+" (seal on)")
				return c.Fail(err)
			}
			c.Printf("\nWARNING: this REPLACES the pinned peer key %s (pinned %s). Only continue for a new NIC or new keys on the peer.\n",
				pairing.Fingerprint(stored.Peer), time.Unix(stored.At, 0).Format("2006-01-02 15:04:05"))
		}
		if !a.Bool("yes") {
			c.Printf("\nDoes the other node show the same code (%s)? Pin this peer? [y/N] ", code)
			line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
			if l := strings.ToLower(strings.TrimSpace(line)); l != "y" && l != "yes" {
				pairLog(c, "declined: "+action+" with "+pairing.Fingerprint(peer.Key)+" on "+m.Ha.Link.Name+" (code "+code+"); nothing stored")
				return c.Failf("not confirmed: nothing was stored")
			}
		}
	}
	if err := pairing.SavePin(c.RP(paths.HAPeerPin), pin); err != nil {
		return c.Fail(err)
	}
	msg := action + " on " + m.Ha.Link.Name + ": pinned " + pairing.Fingerprint(peer.Key) + " (code " + code + ", " + pin.Source
	if a.Bool("yes") {
		msg += ", --yes"
	}
	msg += ")"
	if pin.Prev != "" {
		msg += "; replaced " + pairing.Fingerprint(pin.Prev)
	}
	pairLog(c, msg)
	c.Printf("pinned. Reload the guard to use it: systemctl reload dmz-ha-guard\n")
	return 0
}

// pairLog appends one line to the pair log (best effort: a log that cannot be written never blocks the pin).
func pairLog(c *cli.Ctx, line string) {
	p := c.RP(paths.HAPairLog)
	if os.MkdirAll(filepath.Dir(p), 0o700) != nil {
		return
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", c.Now().UTC().Format(time.RFC3339), line)
}
