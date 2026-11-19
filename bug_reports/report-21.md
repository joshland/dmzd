# report-21: dmzd-webbs freezes at the takeover plan prompt (the console keeps reading stdin while `sudo dmzctl bootstrap` runs)

- **Status:** fixed in 1.40.40 (field proof pending)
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

Fixed in 1.40.40 as R-WEB-39: `webbs.Console` is the one reader; it waits with select (no blocking read), reads only when not paused, and `runSudo` (and the install exec) pause it around the child. Tests: `TestConsole_RWEB39_PausedConsoleLeavesInputToTheChild` (a pipe stands for the terminal; the child reads the line while the console is alive and idle), `TestConsole_RWEB39_BufferedInputPartialLinesAndEOF`; the takeover offer now warns about the lost connection and names `sudo dmzctl host confirm` (`TestTakeover_RWEB33_WarnsBeforeTheQuestion`). No pty test: stdlib has none; the mechanism is tested on a pipe. Field proof on a real terminal is pending.

## Related decisions

R-WEB-33; [Q-WEB-3](../decision/Q-WEB-3.md) (the takeover renumbers the machine; how to handle the lost connection).
