// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// AskFunc prints a prompt and returns the answer; false at the end of the input or when ctx ends. Every blocking wait of the dialog goes through it, so it
// must select on ctx as well as on the typed lines (R-WEB-40): a dialog never holds up the shutdown.
type AskFunc func(ctx context.Context, prompt string) (string, bool)

// ConsolePair is the pairing dialog of the console (R-WEB-21): search the link, choose the peer, type its pairing code (the wrong code is
// asked again up to the peer's limit). Nothing here stops the server: every failure is a line of text and the dialog ends. ask prints a
// prompt and returns the answer, false at the end of the input. The dialog ends by itself when ctx ends, when another node has paired with this one
// or when a draft was saved here (R-WEB-40), and says so.
func (p *Pairing) ConsolePair(ctx context.Context, ask AskFunc, out io.Writer) {
	if p.Off() {
		fmt.Fprintln(out, "Pairing is switched off: too many wrong codes. Start dmzd-webbs again to pair.")
		return
	}
	fmt.Fprintln(out, "Looking for another dmzd-webbs on the link ...")
	found, err := p.Search(ctx)
	if err != nil {
		fmt.Fprintf(out, "The search failed: %v\n", err)
		return
	}
	p.consoleWith(ctx, found, ask, out)
}

// otherSide says why a dialog has nothing left to do: a peer paired with this node and drives it, or a draft was saved here (by this node's page or by a
// peer). Empty while the dialog still has a purpose. R-WEB-40.
func (p *Pairing) otherSide() string {
	if pb := p.PairedBy(); pb != nil {
		return pb.Name + " paired with this node; nothing to type here."
	}
	if by, ok := p.srv.DraftSaved(); ok {
		if by != "" {
			return "A draft was saved by " + by + "; nothing to type here."
		}
		return "A draft was saved; nothing to type here."
	}
	return ""
}

// consoleWith is the dialog after the search: the choice and the code. It runs the dialog under a context that also ends when otherSide has something to say.
func (p *Pairing) consoleWith(ctx context.Context, found []Peer, ask AskFunc, out io.Writer) {
	if m := p.otherSide(); m != "" {
		fmt.Fprintln(out, m)
		return
	}
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	a := p.srv.opt.Activity
	a.Event("pair-dialog-started", "found", strconv.Itoa(len(found)))
	defer func() {
		why := "finished"
		switch {
		case ctx.Err() != nil:
			why = "stopped"
		case dctx.Err() != nil:
			why = "other-side"
		case p.Link() != nil:
			why = "paired"
		}
		a.Event("pair-dialog-ended", "outcome", why)
	}()
	go func() {
		t := time.NewTicker(50 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-dctx.Done():
				return
			case <-t.C:
				if p.otherSide() != "" {
					cancel()
					return
				}
			}
		}
	}()
	p.dialog(dctx, found, ask, out)
	if ctx.Err() == nil && dctx.Err() != nil {
		if m := p.otherSide(); m != "" {
			fmt.Fprintln(out, m)
		}
	}
}

func (p *Pairing) dialog(ctx context.Context, found []Peer, ask AskFunc, out io.Writer) {
	if len(found) == 0 {
		fmt.Fprintln(out, "Nobody answered. Start dmzd-webbs on the other node, on the same network, and try again.")
		return
	}
	for i, f := range found {
		fmt.Fprintf(out, "  %d. %s  %s  (certificate %s)\n", i+1, f.Name, f.Addr, f.FP)
	}
	pick := found[0]
	if len(found) > 1 {
		ans, ok := ask(ctx, fmt.Sprintf("Pair with which node? (1-%d, or empty for 1) [1] ", len(found)))
		if !ok {
			return
		}
		n := 1
		if t := strings.TrimSpace(ans); t != "" {
			n, _ = strconv.Atoi(t)
		}
		if n < 1 || n > len(found) {
			fmt.Fprintln(out, "Not a choice.")
			return
		}
		pick = found[n-1]
	}
	misunderstood := 0
	for {
		code, ok := ask(ctx, fmt.Sprintf("Pairing code shown on %s (type the code, or empty to give up): ", pick.Name))
		if !ok || strings.TrimSpace(code) == "" {
			fmt.Fprintln(out, "Not paired.")
			return
		}
		_, err := p.ConnectPeer(ctx, pick, code)
		if err == nil {
			fmt.Fprintf(out, "Paired with %s. The form in the browser now sets both nodes.\n", pick.Name)
			return
		}
		fmt.Fprintf(out, "%v\n", err)
		var nc *ErrNotThePeersCode
		if errors.As(err, &nc) {
			// R-WEB-29: a misunderstanding: ask again; R-WEB-40: but only once, the second one ends the dialog with the way out
			if misunderstood++; misunderstood >= 2 {
				if nc.Own {
					fmt.Fprintln(out, "That is this node's own code: type the code shown on the OTHER node, or an empty line to stop. Not paired; type pair to start again.")
				} else {
					fmt.Fprintln(out, "That is still not the other node's code: type the code shown on the OTHER node, or an empty line to stop. Not paired; type pair to start again.")
				}
				return
			}
			continue
		}
		var wc *ErrWrongCode
		if !errors.As(err, &wc) || wc.Left <= 0 {
			return
		}
	}
}
