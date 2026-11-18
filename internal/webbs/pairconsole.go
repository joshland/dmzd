// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// ConsolePair is the pairing dialog of the console (R-WEB-21): search the link, choose the peer, type its pairing code (the wrong code is
// asked again up to the peer's limit). Nothing here stops the server: every failure is a line of text and the dialog ends. ask prints a
// prompt and returns the answer, false at the end of the input.
func (p *Pairing) ConsolePair(ctx context.Context, ask func(prompt string) (string, bool), out io.Writer) {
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

// consoleWith is the dialog after the search: the choice and the code.
func (p *Pairing) consoleWith(ctx context.Context, found []Peer, ask func(prompt string) (string, bool), out io.Writer) {
	if len(found) == 0 {
		fmt.Fprintln(out, "Nobody answered. Start dmzd-webbs on the other node, on the same network, and try again.")
		return
	}
	for i, f := range found {
		fmt.Fprintf(out, "  %d. %s  %s  (certificate %s)\n", i+1, f.Name, f.Addr, f.FP)
	}
	pick := found[0]
	if len(found) > 1 {
		ans, ok := ask("Pair with which node? [1] ")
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
	for {
		code, ok := ask(fmt.Sprintf("Pairing code shown on %s (empty to give up): ", pick.Name))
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
			continue // R-WEB-29: a misunderstanding: ask again
		}
		var wc *ErrWrongCode
		if !errors.As(err, &wc) || wc.Left <= 0 {
			return
		}
	}
}
