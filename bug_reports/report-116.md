# report-116: `bootstrap --join` logs in to the primary as root with a key only, and a field unit allows neither

- **Status:** fixed in 2.1.65; proved in the field 2026-12-09 with a key login and the sudo password (see *Field evidence*). The join's ssh-password prompt is not proved on its own.
- **Found:** 2026-12-08, the vip-ha pair of report-115, dmzd 2.1.64, node B (the secondary). Addresses and names left out (the repository is public).
- **Area:** `internal/ctl/bootstrap/join.go` (`pull`), `internal/ctl/hassh` (the admin's ssh session of `ha add` and `ha peer setup`)
- **Requirements:** R-CLI-103 (bootstrap, the join), Q-CLI-13 (the pairing over SSH with the pinned host key)
- **Severity:** high. The last step of report-115's circle: with the HA link up and the token valid, the join still could not reach the primary.

## What happens

    refused  secrets  the primary 192.168.255.1 answered "bundle": root@192.168.255.1: Permission denied (publickey,password).

The join ran `ssh -o BatchMode=yes root@<primary> dmzctl bootstrap --export-pairing bundle`: as root, with only the keys of the secondary's root, never a
password, never sudo. The field units do not let root log in over ssh, and nothing in the setup puts a key of the secondary's root on the primary. The guide
named the need in one line; no refusal did.

## Expected

Owner, 2026-12-08: "By defult, root cannot login.  the bootstrap process will need to allow ssh passowrds and sudo passwords."

The join logs in as the admin's own account, with their key, agent or ssh password, and becomes root on the primary with sudo, asking for the sudo
password once when it needs one; the way `ha add` and `ha peer setup` already work.

## Reproduction

A pair whose primary has `PermitRootLogin no` (or no key of the secondary's root): `sudo dmzctl bootstrap --join TOKEN` on the secondary.

## Fix and test

2.1.65: the join opens the `hassh` session (`hassh.OpenPinned`, the host key pinned to the token's fingerprint, no question), as `--ssh-user USER` or
else the account that ran sudo, and becomes root with `Session.BecomeRoot` (root, `sudo -n`, or the password asked once on the terminal); the export runs
under sudo with the nonce on stdin after the password. `--ssh-user` no longer defaults to root. A failed login names the login, the address and
`--ssh-user`. Tests: `TestBootstrap_Report116_JoinLogsInAsTheAdmin`, `TestBootstrap_QCLI13_SshIsPinnedAndNeverAsks`,
`TestOpenPinned_Report116_PinsTheKeyAndNeverTrustsOnFirstUse`. R-CLI-103 and docs/install/BOOTSTRAP.md say so.

## Field evidence (2026-12-09, `dmzctl diag` of both nodes; times UTC)

The archives are kept off the repository. Read from the sshd and sudo lines of both journals:

- **04:52 to 04:54, four `--join` attempts on 2.1.64.** 2.1.65 was committed at 05:09. That code ran ssh as root with `BatchMode`; with
  `--ssh-user USER` the primary logged "Connection closed by authenticating user USER [preauth]" three times. The admin then installed their key
  on the primary with a password login from the secondary (04:53:37), copied their own private key into `/root/.ssh` on the secondary, and the
  fourth attempt was let in by that key (04:54:50). This is the "first join that failed" of report-115.
- **14:50, on 2.1.65: the join worked.** On the primary: "Accepted publickey for USER", then `sudo -n true` "a password is required", then
  `sh -c true` and `--export-pairing bundle`, `hashes` and `done` under sudo. The key login, the sudo test and the sudo password asked once all
  happened as designed.
- **The ssh-password prompt.** `ha peer setup` (same `hassh.OpenMaster`) shows it working the same day: "Accepted password for USER" on the
  secondary at 14:51:55 and 16:04:48. The join's own password path was not used, because the key was already in place.
- **The token.** On the primary the token was read four times with `sudo jq -r .token /var/lib/dmz/bootstrap/pairing.json`, and once
  `bootstrap --renew-tokens` (no such flag) was tried. This is the evidence for Q-CLI-25.

## Related decisions

Q-CLI-13 (the join over SSH), Q-CLI-23 (half-finished setups), report-115 (the circle this ended).
