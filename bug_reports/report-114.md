# report-114: `dmzctl bootstrap` on the primary issues a pairing token but does not print it when a later step refuses

- **Status:** fixed in 2.1.59 (rig proof not needed: the output of a refused run)
- **Found:** 2026-12-07, two new vip-ha nodes, `sudo dmzctl bootstrap --role primary` on the first node, then `--role secondary` on the second
- **Area:** `internal/ctl/bootstrap/bootstrap.go` (the `pairing` step, around line 500 to 540); `internal/ctl/bootstrap/token.go`
- **Requirements:** none found in `docs/spec/` that says the primary prints the token; the behaviour is documented in `docs/install/BOOTSTRAP.md` (step `pairing`) and `docs/install/QUICKSTART.md`. A requirement should be confirmed or raised as a decision.
- **Severity:** medium: the pair cannot be joined from the printed output; the operator must read the token from a file by hand

## What happens

The primary's plan and apply both say `changed  pairing  issued a pairing token, valid until 2026-12-08 04:59:53Z`. No token string is printed. The secondary then refuses:

    refused       secrets    the HA secret /etc/dmz/ha/vrrp.secret is missing: on the primary run `dmzctl bootstrap`, then here `dmzctl bootstrap --join TOKEN`

The primary also stopped at `linkpair` (no peer answered on ha0), so the operator had nothing else to copy from. Running `dmzctl bootstrap --new-token` on the primary has the same effect.

The token is only in `/var/lib/dmz/bootstrap/pairing.json` (key `token`), which the operator has to find and parse by hand.

## Cause (found in review, 2026-12-08)

The token is printed, by `summary()`, but only when the run reaches its end. `main()` returned before `summary()` on any refusal. On a primary, `linkpair` refuses until the secondary has joined (no peer answers on ha0), and the secondary cannot join without the token, so the token was never shown: a deadlock in the documented flow. `--new-token` and a rerun with a valid token ended the same way.

## Expected

The `pairing` step prints the token it issued, with its expiry, in the step's output (in the same way the docs show it in `BOOTSTRAP.md`), and says where it is kept. Like the docs say, the token is what the secondary's `--join` needs.

## Reproduction

1. On a fresh node with `role: primary` and a valid config: `sudo dmzctl bootstrap` and answer `y`.
2. Observe the `pairing` line: `issued a pairing token, valid until ...`, with no token in the output.
3. `sudo jq -r .token /var/lib/dmz/bootstrap/pairing.json` shows the token.

## Where in the code

- `internal/ctl/bootstrap/bootstrap.go`, the `pairing` step: the `result` detail is `"issued a pairing token, valid until " + stamp(...)`; the encoded token (`t.Encode()`) is written to `pairingPath` but not put in the detail.
- `internal/ctl/bootstrap/token.go`: `Pairing` has `Token` (`json:"token"`).

## Fix and test

Fixed: a refusal in the apply phase now calls `summary()`, so the token and the `--join` command are printed after the refusal text. Test: `TestBootstrap_Report114_TokenIsPrintedWhenLinkpairRefuses` (fails on the old output; checks the printed token is the one in `pairing.json` and that `ParseToken` accepts it). Not done: treating "the secondary has not joined yet" as a waiting state instead of a refusal.

Original proposal:

Put the encoded token in the step's output when it is issued (not in the "already valid" case, where it would be repeated). A test in `internal/ctl/bootstrap` should run the `pairing` step on a primary and check that the detail contains a string that `ParseToken` (or the equivalent decoder) accepts, and that it matches the token in `pairing.json`. The test must fail on the current output.

## Related

- `docs/install/BOOTSTRAP.md` (`pairing`, `--new-token`)
- `docs/admin/KEY-ROTATION.md` (the pairing token)
- Field note: the operator found the token only by reading `pairing.json`.
