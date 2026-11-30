# report-78: an `admin` block without `enabled: true` validates and is ignored without a word

- **Status:** fixed in 2.0.35
- **Found:** 2026-11-29, field HA pair on 2.0.32, after `admin.peer` was added to `gateway.yml` by hand
- **Area:** validation (`internal/validate`), admin overlay (`admin:`)
- **Requirements:** R-VAL-11, R-VAL-13, R-VAL-202 (the precedent), R-VAL-454 (new)
- **Severity:** medium. Nothing breaks, but a setting the admin wrote has no effect and nothing says so: no overlay, no peer config sync, no key sync.

## What happens

An `admin:` block whose `enabled` is absent (or null, or `false`) but that has other keys (`peer`, `prefix`, `port`, `paths`) passes `dmzctl
validate` with `OK`, and the apply does nothing with it. `dmzctl doctor` keeps saying `no peer is configured (admin.peer)`, although
`admin.peer` is in the file. The admin has no hint that `enabled: true` is missing.

## Expected

The same as for `ha` (R-VAL-202): an `admin` block with keys but without `enabled` is an error,
`admin.enabled: must be true or false (or remove the admin block)`. `enabled: false` is an explicit choice and stays valid, but when other keys
are present `validate` names them in a warning (R-VAL-13), which never changes the exit status (R-VAL-11):
`admin.enabled is false: admin.<keys> are not used (no overlay, no peer sync, no key sync)`.

## Reproduction

A valid schema 2 document; add

    admin:
      peer:
        public_key: <a WireGuard public key>
        endpoints: {lan: <the peer's LAN address>}

`dmzctl validate` prints `OK` with no warning; `dmzctl doctor` still reports no peer.

## Where in the code

`internal/validate/admin.go` `checkAdmin` returns as soon as `admin.enabled` is not truthy (line 63); before that it only checks unknown keys
and a non-boolean `enabled`. `internal/model/admin.go` `resolveAdmin` (lines 53-55) returns nil for the same condition, so the block is
dropped. `internal/cli/core.go` `Warnings` has no row for it.

## Fix and test

R-VAL-454 (new, docs/spec/validation.md): (a) `admin` with keys other than `enabled`, `enabled` absent or null: the error above; (b)
`enabled: false` with other keys: the warning above. Tests: TestCheckAdmin_RVAL454_KeysWithoutEnabledAreRefused,
TestCheckAdmin_RVAL454_EnabledFalseAloneIsFine (a guard: 2.0.34 already accepted these), TestWarnings_RVAL454_DisabledAdminKeysWarn. The fixture of
TestReceive_RCLI79_CarriesEveryCommonSecret had such a block (`admin: {peer: {api_token_file: ...}}`) and now says `enabled: false`. No golden changes (no example has an `admin` block;
not an error case of `reference/golden_errors`).

**Upgrade note.** A node whose `gateway.yml` still has a hand-written `admin` block without `enabled` is invalid after the upgrade: `validate`,
`apply` and the commands that need a valid config refuse it with the error above. Add `enabled: true` (to use the overlay) or `enabled: false`
(to keep the block unused), or remove the block, before or right after upgrading.

## Related decisions

None; the fix follows R-VAL-202's rule for `ha`.
