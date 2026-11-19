# report-21: dmzd-webbs freezes at the takeover plan prompt (the console keeps reading stdin while `sudo dmzctl bootstrap` runs)

- **Status:** open
- **Found:** 2026-11-18, owner, field test, `dmzd-webbs 1.40.39`: install answered `y`, takeover offered, answered `y`, `dmzctl bootstrap` printed its plan and "Apply this plan? [y/N]", then nothing: "it froze at that point".
- **Area:** `cmd/dmzd-webbs/main.go` (console, `offerInstall`, `runSudo`), `internal/webbs/takeover.go`
- **Requirements:** R-WEB-33 (the takeover after the install). A new requirement for the terminal hand-off.
- **Severity:** high for the first-run path: the admin cannot finish the takeover from the tool, and it is not clear whether the takeover started.

## What happens

`main.go:128-140` starts one goroutine that reads `os.Stdin` through a `bufio.Reader` for the whole run (the pairing dialog and the install questions take their answers from the `lines` channel). It is never stopped or paused. `offerInstall` then runs `sudo dmzctl bootstrap` with `cmd.Stdin = os.Stdin` (`runSudo`). Two readers now share one terminal: the parent's goroutine and the child. Keystrokes go to whichever reads first, so the `y` typed at the child's "Apply this plan? [y/N]" can be taken by the parent, and the child waits for ever. The earlier prompts did not show it: they are answered by the parent itself, and `sudo dmzd-webbs install` reads nothing from stdin.
This is the likely cause, not proven: no terminal log of the frozen session exists, and the second suspect is the network change itself (the takeover renumbers the machine; an ssh session then stops answering, with the dead-man timer running). The two look the same from the terminal.

## Expected

While a child that needs the terminal runs (`sudo dmzctl bootstrap`, any `runSudo` command), the parent reads nothing from stdin. After it returns, the console works again. The tool also says plainly, before the takeover, what a connection loss looks like and how to confirm from the console (see the decision record on renumbering).

## Reproduction

Run `dmzd-webbs` in a pty, reach the install and takeover questions, answer `y`, and answer the plan prompt; a pty test with a fake child that reads one line shows whether the child gets it.

## Where in the code

`cmd/dmzd-webbs/main.go:128-146` (the reader), `:206-211` (`runSudo`), `:228-259` (`offerInstall`), `internal/webbs/takeover.go`.

## Fix and test

Not started. Test first, with a pty: a fake child that reads a line must receive the typed line while the console goroutine is alive. Fix by pausing the reader (a gate the goroutine checks before it reads, or reading only on demand in `ask`) for the time of the child.

## Related decisions

R-WEB-33; see the decision record on a renumbering takeover (raised with this report).
