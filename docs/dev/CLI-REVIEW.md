# CLI review: the commands today and a simpler shape (Q-CLI-19)

Written 2026-11-25 for the owner's review of [Q-CLI-19](../decision/Q-CLI-19.md). The owner asked: "write me a document to review of the current commands
and proposed simplification to review, I want more detail. Scenarios would be nice as well." Nothing here is decided or built. Section 5 lists what the owner decides.

The numbers come from the build of master on 2026-11-25 (1.40.103): every command's `--help` was walked and counted. The full list is the appendix.
The field evidence is the owner's command log from the first field unit ([NEXT-RELEASE.md](NEXT-RELEASE.md) section 14, *Field baseline*).

## 1. What exists today

### 1.1 Totals

| | Count |
|---|---|
| `dmzctl` top-level commands | **44** (the main help is 55 lines) |
| `dmzctl` commands and subcommands | 180 entries, 145 of them runnable leaves |
| Flag definitions across `dmzctl` | **271**; 136 distinct long flags |
| Commands with both `--dry-run` and `--no-apply` | 17 (two flags for "do not apply", spelled differently) |
| Largest flag sets | `ha convert` 20, `bootstrap` 17, `vpn site add` 13, `migrate opnsense` 13, `vpn policy set` 12, `vpn request approve` 9, `takeover` 8 |
| Binaries in the packages | 10: `dmzctl`, `dmzd`, `dmz-setup`, `dmzd-webbs`, `dmz-client`, `dmz-mcp`, `dmz-vpn`, `dmz-ha-guard`, `dmzd-witness`, `dmzd-migrate-wasm` |
| Binaries an admin types | 5: `dmzctl`, `dmz-setup`, `dmzd-webbs` (`install`), `dmz-client` (VPN users), `dmz-mcp` (set up once for an assistant) |

### 1.2 Every top-level command

Root: **yes** means it changes the system or reads a root-only file (`/etc/dmz/gateway.yml` is not world-readable, so most commands need root just to read
the config); **part** means it runs without root but shows less, and does not always say why; **no** means files only. `--host`: **yes** means it runs
against a remote dmzd over ssh (the API); **refused** means it says it has no remote form. The root column is read from the code and the field log;
the build of this proposal checks it per command.

| Command | Subcommands | Flags | Root | `--host` | Tag |
|---|---|---|---|---|---|
| `validate` | | 1 (`--peer`) | part | yes | change |
| `apply` | | 6 (`--check`, `--window`, `--confirm-now`, `--force-network`, `--extra-vars`, `--tags`) | yes | yes | change |
| `confirm` | | 0 | yes | yes | change |
| `plan` | | 0 | | yes (only) | change |
| `rollback` | | 0 | | yes (only; locally it refuses) | change |
| `config` | | 0 | | yes (only) | see-and-debug |
| `setup` | (runs `dmz-setup`) | 0 (its own 5 after `--`) | yes | refused | bring-up |
| `takeover` | | 8 | yes | refused | bring-up |
| `host` | check, adopt, takeover, status, confirm, rollback, probe | 7 | yes | refused | bring-up |
| `bootstrap` | rollback | 17 | yes | refused | bring-up, HA, secrets |
| `provision` | start, off, reinsert, status, terraform | 4 | yes | refused | bring-up |
| `installer` | enable, disable, status, shell, dialog | 3 | yes | refused | bring-up |
| `probe` | enable, disable, status | 3 | yes | refused | bring-up |
| `webbs` | on, off, status | 2 | yes | refused | bring-up |
| `status` | | 0 | part | yes | see-and-debug |
| `converged` | | 0 | part | yes | see-and-debug |
| `doctor` | | 2 | part | yes | see-and-debug |
| `test` | | 1 | yes | no remote form | see-and-debug |
| `journal` | on, off, status, show | 3 | on/off yes | no remote form | see-and-debug |
| `diag` | | 5 | yes | no remote form | see-and-debug |
| `routing` | status | 0 | yes | refused | see-and-debug |
| `conn` | list, top, watch, stats, kill, drops | 24 | yes | refused | see-and-debug |
| `dns` | reload, leases, status, reconcile, override (list, host, zone), history, top, stats, flush | 12 | yes | refused | see-and-debug, change |
| `dhcp` | status, leases, history, release, reserve | 12 | yes (Kea's socket; without root it says "Kea not reachable") | refused | see-and-debug, change |
| `addr` | list, add, rm | 6 | yes | refused | change |
| `fw` | show, counters, snat (list, add, rm), forward (list, add, rm) | 22 | yes | refused | see-and-debug, change |
| `ha` | status, history, failover, takeback, rate-reset, maintenance, pair, convert, sync (status, off, on) | 28 | yes | refused | HA |
| `ipv6` | tunnel (status, update) | 1 | yes | refused | see-and-debug |
| `shaping` | status, sample | 0 | yes | refused | see-and-debug; `sample` is timer-only |
| `vpn` | status, init, ns (3), ping, trace, request (6), client (4), site (4), policy (2), key (2), access, explain, map | 70 | yes | refused | VPN |
| `monitor` | status, on, off | 7 | yes | refused | advanced |
| `expire` | list, run | 0 | yes | refused | advanced; `run` is daemon-only |
| `emergency` | listen-on, off, status | 4 | yes (console) | no remote form | advanced (recovery) |
| `backup` | create, list, show, prune | 1 | yes | no remote form | undo |
| `restore` | | 2 (`--last-good`, `--yes`) | yes | no remote form | undo |
| `migrate` | opnsense, check, upgrade | 17 | opnsense: no; check: yes unless `--no-live` | refused | migrate |
| `secret` | generate, set, check, migrate | 6 | yes | check and set: yes | secrets |
| `secrets` | migrate | 0 | yes | refused | duplicate of `secret migrate` (the package runs it) |
| `unmanage` | | 1 | yes | refused | advanced (Terraform) |
| `features` | | 1 | no (with a file) | refused | advanced |
| `diagram` | | 2 | no (with a file) | refused | advanced |
| `motd` | | 0 | no | | advanced (the login message) |
| `help` | topics: bootstrap, dr, emergency | 0 | no | | help |
| `completion` | | 0 | no | | packaging |

Every subcommand with its flags is in the appendix.

### 1.3 The other binaries

| Binary | Who runs it | Commands and flags |
|---|---|---|
| `dmzd` | systemd (`dmzd.service`), the renderer in tests | `render`, `serve`, `proxy`, `dns-names`, `dns-kick`, `completion`. Not an admin command. |
| `dmz-setup` | the admin, or `dmzctl setup` | One dialog that writes `gateway.yml`; 5 flags (`--output`, `--validate`, `--dry-run`, `--edit`, `--purge-ha`). |
| `dmzd-webbs` | `dmzctl webbs on`, `dmzctl provision`, or the admin | The browser setup. Subcommands `install`, `terraform`, `status`, `log`, `--workstation`; 8 flags (`-listen`, `-network`, `-pair`, `-node`, `-out`, `-fix`, `-announce`, `-announce-until`). The runbook has the admin type `sudo dmzd-webbs install FILE --replace` once. |
| `dmz-client` | a VPN user's own machine | init, request, import, up, down, status, watch. Separate audience; out of scope here. |
| `dmz-mcp` | an assistant (Claude Code and others) | 12 tools: `dmz_status`, `dmz_test`, `dmz_get_config`, `dmz_validate`, `dmz_plan`, `dmz_render`, `dmz_apply`, `dmz_confirm`, `dmz_rollback`, `dmz_secrets_check`, `dmz_features`, `dmz_diagram`. |
| `dmz-vpn`, `dmz-ha-guard` | systemd units | Not admin commands. |
| `dmzd-witness` | nobody yet | A stub ("not implemented yet"). |
| `dmzd-migrate-wasm` | the browser | The import inside the webbs page. |

## 2. What is wrong with it

### 2.1 Evidence from the field

The owner brought up, migrated, changed and debugged the first field unit with **14 of the 44 top-level commands** and 6 flags:
`setup`, `bootstrap`, `host check`, `host takeover --rename-links`, `migrate opnsense --in --out`, `validate`, `apply --check`, `apply`, `confirm`,
`status`, `routing status`, `journal`/`journal on`, `ipv6 tunnel status`/`update`, and `--help`. The rest of the diagnosis went through `dmz-mcp` and the dmzd skill.
Typed but wrong: `confimr`, `migrae`, `dmzctl | less`, and `routing status | error_forward.txt`.

### 2.2 Problems, one by one

1. **Nine ways in.** Bringing up a box touches `setup` (and `dmz-setup`), `takeover`, `host` (check, adopt, takeover, status, confirm, rollback, probe),
   `bootstrap`, `provision`, `installer`, `probe`, `webbs` and `dmzd-webbs`. The field session used three of them (`setup`, `bootstrap`, `host takeover`)
   for one box. The runbook uses a fourth (`takeover`). Nothing tells the admin which one is current.
2. **Three confirms and three rollbacks.** `confirm` (an apply), `host confirm` (a takeover), and the takeover-first path confirms by itself.
   `host rollback`, `bootstrap rollback` (which calls `host rollback`), and `rollback`, which only works with `--host`: **on the box, there is no command
   that rolls back a pending apply now**. `dmzctl rollback` prints "works through the API of a remote dmzd ... on the box, run dmzctl apply". The admin waits
   for the timer or uses `restore --last-good`, which is a third mechanism.
3. **The change path is four commands.** `validate`, `apply --check`, `apply`, `confirm`, and the confirm must come from a session that still works, inside
   a window the admin has to remember. Every field change ran all four.
4. **Help that does not fit a screen.** The main help is 55 lines of 44 commands in no order of importance (`monitor` is listed before `confirm`).
   The owner piped it through `less`. `--help` was needed on `apply`, `migrate opnsense` and `host takeover`.
5. **Typos are punished.** `dmzctl confimr` prints a usage line and the names of all 44 commands (about 700 characters), with no "did you mean".
6. **Root is a guessing game.** `status`, `validate`, `journal` and `setup` were typed both with and without `sudo` in the field. Without root,
   `status` says "cannot read /etc/dmz/gateway.yml" and goes on with half a picture, and `status` reports "DHCP leases n/a (Kea not reachable)" when the
   real problem is a permission denied on Kea's control socket. Nothing says "run it with sudo".
7. **Two spellings of "do not apply".** 17 commands take both `--dry-run` and `--no-apply`.
8. **Flags left over from the Ansible past.** `apply --extra-vars` (`-e dmz_rename_links=true` is the documented way to rename NICs in an apply, in
   [HA-CONVERT.md](../install/HA-CONVERT.md) and [HOWTO-NETWORK.md](../admin/HOWTO-NETWORK.md)) and `apply --tags`.
9. **Flags only the rig or the daemon need, in the admin's help.** `shaping sample` (a timer), `expire run` (the daemon), `provision reinsert` (the apply
   runs it), `host probe` (the probe login's forced command), `secrets migrate` (the package), `installer shell` (the account's login shell),
   `converged` (scripts and the rig).
10. **Inconsistent names.** `secret` and `secrets`; `host takeover` and `takeover`; `addr` but `ha`; `fw forward` but `dhcp reserve`; `ipv6 tunnel` is the
    only thing under `ipv6`; `routing` has one subcommand.
11. **Status is split ten ways.** `status`, `ha status`, `dhcp status`, `dns status`, `routing status`, `ipv6 tunnel status`, `shaping status`,
    `vpn status`, `host status`, `journal status`, `provision status`, `webbs status`, `installer status`, `probe status`.
12. **Some commands exist only for `--host`.** `plan`, `config` and `rollback` refuse to run on the box itself, although a plan is exactly what
    `apply --check` prints.

## 3. The proposed shape

### 3.1 Eight task commands

The admin thinks in tasks: bring it up, look at it, change it, undo, migrate, make a pair, find out what is wrong, get help. Each task is one command.
Each task command shows **at most three flags** in its help; anything else is asked in a dialog, detected, or read from `gateway.yml`.

| Command | What it does | Subcommands | Flags (max 3) | Replaces |
|---|---|---|---|---|
| `dmzctl setup` | Bring up this box: check, take over the NICs, confirm by itself, start provisioning; with a pair, join the peer. One guided dialog on the console; the same steps in the browser. | `setup` (the dialog), `setup status`, `setup done` (end provisioning, then the final checks), `setup join CODE` (the second node of a pair), `setup terraform` (hand the box to Terraform) | `--lan NIC`, `--address CIDR`, `--dry-run` | `takeover`, `host` (all), `bootstrap`, `provision`, `installer`, `probe`, `webbs`, `setup`, `dmz-setup`, `unmanage` |
| `dmzctl status` | One screen: links, services, HA, routing, DHCP, DNS, VPN, tunnel, journal; every red line names the next command. With an area, the detail of that area. | `status [AREA]`: `routing`, `ha`, `dhcp`, `dns`, `vpn`, `tunnel`, `shaping`, `conn` | `--json`, `--watch` | `status`, `converged`, every `* status`, `routing`, `config` |
| `dmzctl change` | Validate, show the plan, apply, then ask "keep this change?" on the terminal; no answer within the window rolls it back and says so. Given a file, it installs that file first. Object edits are subcommands. | `change [FILE]`, `change --check`, `change keep` (from a second session), `change forward add/rm/list`, `change snat ...`, `change address ...`, `change reserve ...`, `change zone add`, `change route add` | `--check`, `--window MIN`, `--yes` | `validate`, `apply`, `confirm`, `plan`, `fw forward`, `fw snat`, `addr`, `dhcp reserve`, `dmzd-webbs install` |
| `dmzctl undo` | Undo the pending change now; with nothing pending, go back to the last confirmed state (under the same "keep?" question). | `undo`, `undo list`, `undo to POINT` | `--yes` | `rollback`, `host rollback`, `bootstrap rollback`, `restore`, `backup list` |
| `dmzctl migrate` | Convert an OPNsense or pfSense export (detected), check it against the box and the old firewall, cut over. | `migrate FILE` (convert; asks the NIC for each device, listing MACs), `migrate check`, `migrate cutover`, `migrate schema` | `--out DIR`, `--beside` (the parallel draft only) | `migrate opnsense`, `migrate check`, `migrate upgrade` |
| `dmzctl ha` | Make, look at and steer a pair. | `ha convert` (a dialog), `ha pair`, `ha status`, `ha failover`, `ha maintenance on/off` | `--yes` | `ha` (the common five; the rest move to advanced) |
| `dmzctl doctor` | Everything that checks the box: the doctor checks, the self-test, and for each failure the last journal lines of the unit concerned. | `doctor`, `doctor log` (the operations journal), `doctor bundle` (the archive for a bug report) | `--json`, `--since` | `doctor`, `test`, `journal show`, `diag` |
| `dmzctl help` | Short help, topics and the ten field tasks as worked examples. | `help`, `help TASK` | | `help`, `motd` text |

Two more stay at the top because admins use them often enough: **`dmzctl secret`** (`set`, `check`, `rotate`: the browser names `secret set PATH`
for every secret, and rotation is scenario g) and **`dmzctl vpn`** (enrolling users is everyday work). That makes ten names in the main help.

### 3.2 Advanced: kept, out of the main help

Everything else keeps working under its current name and is listed in `dmzctl help advanced`, not in the main help:
`conn`, `dns`, `dhcp` (except `reserve`), `fw show`/`counters`, `monitor`, `shaping`, `expire`, `emergency`, `features`, `diagram`, `backup create`/`prune`,
`ha history`/`takeback`/`rate-reset`/`sync`, `ipv6 tunnel update`, `journal on`/`off` (see open point 9), `completion`.
Moved out of sight entirely (they are called by a timer, the daemon, a unit or the package, never typed): `shaping sample`, `expire run`, `provision reinsert`,
`host probe`, `installer shell`, `secrets migrate`, `motd`.

### 3.3 The full mapping, old to new

| Today | Proposed | Note |
|---|---|---|
| `validate [--peer]` | `change --check` (validates first); `validate` stays as an advanced alias | `--peer` is asked by `ha convert`, not typed |
| `apply` | `change` | |
| `apply --check` | `change --check` | |
| `apply --window N` | `change --window N` | |
| `apply --confirm-now` | `change --yes` | |
| `apply --force-network`, `--extra-vars`, `--tags` | dropped from help; `-e dmz_rename_links=true` becomes automatic when the config renames NICs | the rig keeps the flags through the alias |
| `confirm` | `change keep` (or answer "y" to the question) | `confirm` stays as an alias |
| `plan` (remote only) | `change --check` (local and remote) | |
| `rollback` (remote only) | `undo` (local and remote) | today nothing undoes a pending apply on the box |
| `config` (remote only) | `status config` | |
| `setup`, `dmz-setup` | `setup` (the dialog asks whether to configure on the console or in the browser) | |
| `takeover` | `setup` | |
| `host check` | `setup --dry-run` (also run by `setup` first) | |
| `host adopt` | `setup --dry-run` prints the draft | |
| `host takeover [--rename-links]` | `setup` (renaming is decided, not flagged) | |
| `host status` | `setup status` | |
| `host confirm` | `change keep` (one confirm for everything) | |
| `host rollback`, `bootstrap rollback` | `undo` | |
| `host probe` | hidden (the probe login's forced command) | |
| `bootstrap` (17 flags) | `setup` (single), `setup join CODE` (pair), `secret rotate` (HA secret, token) | its pairing export, join token, ssh options are asked |
| `provision start/off/status` | `setup` starts it, `setup done` ends it, `setup status` shows the codes | |
| `provision terraform` | `setup terraform` | |
| `provision reinsert` | hidden | |
| `installer enable/disable/status/dialog` | `setup` (the console dialog); enable/disable in advanced | |
| `installer shell` | hidden | |
| `probe enable/disable/status` | advanced | the read-only probe login |
| `webbs on/off/status`, `dmzd-webbs` | `setup` offers the browser; `setup status` shows it | `dmzd-webbs` is started by dmzctl only |
| `dmzd-webbs install FILE --replace` | `change FILE` | |
| `status` | `status` | |
| `converged` | `status --json` has `converged`; `converged` stays for scripts | |
| `ha status`, `dhcp status`, `dns status`, `routing status`, `ipv6 tunnel status`, `shaping status`, `vpn status` | `status ha`, `status dhcp`, ... | the old forms are aliases |
| `doctor` | `doctor` | |
| `test` | `doctor` (runs it) | `test NAME` stays in advanced |
| `journal show` | `doctor log` | |
| `journal on/off/status` | advanced (open point 9) | |
| `diag` | `doctor bundle` | `--anonymize` becomes the default |
| `fw forward add/rm/list` | `change forward add/rm/list` | positional: `change forward add tcp/443 192.168.1.10[:8443]` |
| `fw snat add/rm/list` | `change snat add/rm/list` | |
| `addr add/rm/list` | `change address add/rm/list` | |
| `dhcp reserve` | `change reserve add` | |
| (none) | `change zone add`, `change route add` | the frozen request of 2026-11-21 |
| `fw show`, `fw counters`, `conn *`, `dns *`, `dhcp leases/history/release` | advanced | |
| `restore POINT`, `restore --last-good` | `undo to POINT`, `undo` | |
| `backup list` | `undo list` | |
| `backup create/show/prune` | advanced | |
| `migrate opnsense --in F --out D --mac ...` | `migrate F` (asks the NIC per device) | `--mac` stays for scripts |
| `migrate check --sense F` | `migrate check` (remembers the export) | |
| `migrate upgrade` | `migrate schema` | |
| (planned, R-MIG-18) | `migrate cutover` | |
| `ha convert` (20 flags) | `ha convert` (a dialog; flags for scripts only) | |
| `ha pair`, `ha failover`, `ha maintenance` | same | |
| `ha history`, `takeback`, `rate-reset`, `sync` | advanced | |
| `ipv6 tunnel update` | advanced (the timer runs it) | |
| `secret generate/set/check` | `secret set/check`; `generate` advanced | |
| `secret migrate`, `secrets migrate` | hidden (the package) | one name |
| (bootstrap flags) | `secret rotate ha`, `secret rotate token` | |
| `vpn *` | `vpn *` | unchanged; its own review later |
| `monitor`, `expire`, `emergency`, `features`, `diagram`, `unmanage`, `completion` | advanced | `unmanage` also as `setup terraform --off` |
| `motd`, `shaping sample`, `expire run` | hidden | |
| `help` | `help`, `help TASK` | |

### 3.4 The main help, written out

```
dmzctl: run the dmz firewall on this box.

  setup      bring this box up (or join a pair): sudo dmzctl setup
  status     one screen: what runs, what is wrong, what to type next
  change     validate, show, apply, keep or roll back a change
  undo       undo the pending change, or go back to the last good one
  doctor     check everything; doctor log, doctor bundle for a report
  migrate    convert an OPNsense/pfSense export, check it, cut over
  ha         make, watch and steer a pair
  secret     set, check and rotate secrets
  vpn        WireGuard users and sites
  help       worked examples: dmzctl help TASK

Most commands need root: dmzctl says so when it does.
More commands: dmzctl help advanced.
```

Sixteen lines instead of 55.

### 3.5 Typos and root

- **Typos:** an unknown command prints one line, `dmzctl: no command "confimr". Did you mean "confirm"?` (edit distance 2 or a unique prefix), then
  `dmzctl help` for the list. Never the 44 names. The same for subcommands and flags.
- **Root:** every command declares what it needs (none, read the config, change the system). Without it the command stops before doing anything:
  `dmzctl status needs root to read /etc/dmz/gateway.yml: run sudo dmzctl status`. A permission error on a socket or file says "needs root", never
  "not reachable" (the Kea case); a missing socket says the service is not running. This is the frozen request of 2026-11-25 and is built first.

### 3.6 Compatibility

- Every old command keeps working as a hidden alias through the **2.0** line and is removed in 2.1 (NEXT is 2.0, owner 2026-11-25). On a terminal each alias prints one line to stderr
  with the new form (`dmzctl apply is now dmzctl change`), and then runs. In scripts (no terminal), nothing is printed.
- The API, `dmz-mcp`, Terraform and the rig talk to dmzd, not to the command names, so they are not affected. The rig harness's calls of `dmzctl ...` move
  to the new names in the same change, with a test.
- The docs (runbook, field operations, HA convert, how-tos) change in the same commit as each command.

### 3.7 Fewer binaries for the admin

- `dmz-setup` folds into `dmzctl setup`. The console dialog of `dmz-setup`, the installer dialog and the takeover questions become one dialog.
- `dmzd-webbs` stays a separate program (it runs without privilege and is the unit `dmz-webbs`), but the admin never types it: `dmzctl setup` starts it,
  `dmzctl change FILE` replaces its `install`. `dmzd-webbs --workstation` (setting up nodes from a laptop) stays for that use.
- The admin then types two binaries: `dmzctl` on the box, `dmz-client` on a VPN user's machine.

## 4. Scenarios, today and proposed

Counts are dmzd commands typed (not `pacman`, editors or the browser) and flags typed. "Today" follows the current docs. `sudo` is left out.

### a. Bring up a single box from stock Arch ([FIELD-RUNBOOK.md](../install/FIELD-RUNBOOK.md))

| Today | Proposed |
|---|---|
| `pacman -Sy dmzd-all` | `pacman -Sy dmzd-all` |
| `dmzctl journal on` | `dmzctl setup` (journal on, checks, asks the LAN NIC and address, takes over, confirms itself, starts provisioning, prints the URL and codes) |
| `dmzctl takeover` (or `--lan NIC --address CIDR`) | (browser: configure, save) |
| `dmzctl host status` | `dmzctl secret set PATH` (each secret the page names) |
| `dmzctl provision status` | `dmzctl change ~/gateway.yml` (validates, installs, shows the plan, applies, asks "keep?") |
| (browser: configure, save) | `dmzctl setup done` (ends provisioning, runs doctor and the self-test, one verdict) |
| `dmzctl secret set PATH` (each secret) | `reboot`, then `dmzctl status` |
| `dmzd-webbs install FILE --replace` | |
| `dmzctl apply --check`, `dmzctl apply`, `dmzctl confirm` | |
| `dmzctl provision off` | |
| `dmzctl status`, `dmzctl doctor`, `dmzctl test`, `dmzctl converged` | |
| `reboot`, then the four checks again | |
| **13 commands (+ secrets), 2 to 4 flags, 2 binaries** | **4 commands (+ secrets), 0 flags, 1 binary** |

### b. Migrate from OPNsense beside the old box, then cut over ([MIGRATE-CHECK.md](../admin/MIGRATE-CHECK.md), [FIELD-OPERATIONS.md](../admin/FIELD-OPERATIONS.md))

| Today | Proposed |
|---|---|
| `ip -br link` (find the MACs) | `dmzctl migrate config.xml` (lists this box's NICs with MACs and asks which one each OPNsense device becomes; writes the beside-the-old-box draft and the final one; runs the check) |
| `dmzctl migrate opnsense --in config.xml --out ./cutover --mac vtnet0=MAC --mac vtnet1=MAC` | `dmzctl change gateway-parallel.yml` (keep: y) |
| `dmzctl validate` | `dmzctl migrate check` (zero CONFLICT rows before the cutover) |
| `dmzd-webbs install cutover/gateway-parallel.yml --replace` | `dmzctl migrate cutover` (planned, R-MIG-18: the final config under the change question) |
| `dmzctl migrate check --sense config.xml` | |
| `dmzctl apply --check`, `dmzctl apply`, `dmzctl confirm` | |
| cutover by hand: switch off the old box's services, `dmzd-webbs install cutover/gateway.yml --replace`, `apply --check`, `apply`, `confirm` | |
| **12 commands, 8+ flags** | **4 commands, 0 flags** |

### c. A VIP-HA pair: convert a single box ([HA-CONVERT.md](../install/HA-CONVERT.md)), or start from scratch

| Today (convert) | Proposed |
|---|---|
| `dmzctl ha convert --shape vip --ha-nic MAC --primary-wan ... --primary-lan ... --secondary-wan ... --secondary-lan ... --secondary-*-mac ...` | On the primary: `dmzctl ha convert` (asks the shape, the HA NIC, the peer's addresses; reads the peer's MACs over the pairing link like webbs does; writes and validates both files) |
| edit the backup's MACs into `gateway.secondary.yml` | `dmzctl change` (the primary's file; renaming is automatic) |
| `dmzctl validate gateway.primary.yml`, `dmzctl validate gateway.secondary.yml --peer gateway.primary.yml` | On the backup: `dmzctl setup join CODE` (takes over, receives its file and the secrets over the pairing link, joins) |
| copy the secondary file to the backup | `dmzctl ha status` on both |
| `dmzctl backup create` | |
| install the primary file; `dmzctl secret check`; `dmzctl bootstrap --dry-run` | |
| `dmzctl apply --check`, `dmzctl apply -e dmz_rename_links=true`, `dmzctl confirm` | |
| on the backup: `dmzctl bootstrap --join TOKEN` | |
| `dmzctl ha pair` on both | |
| `dmzctl ha status`, `dmzctl doctor`, `dmzctl converged` | |
| **15 to 17 commands, 12+ flags, a file copy** | **4 commands (5 with the second `ha status`), 0 flags** |

From scratch (two stock boxes): today [HA-SETUP.md](../install/HA-SETUP.md) runs `setup` or webbs pairing, `bootstrap` on the primary and `bootstrap --join`
on the backup, then the change path. Proposed: `dmzctl setup` on the first box, choose "pair" in the browser (webbs pairing finds the second box),
`dmzctl setup join CODE` on the second, `dmzctl change` on the first. 3 commands, 0 flags.

### d. Add a port forward

| Today | Proposed |
|---|---|
| `dmzctl fw forward add --proto tcp --port 443 --to 192.168.1.10 [--to-port 8443] [--wan-ip ...]` | `dmzctl change forward add tcp/443 192.168.1.10:8443` (plan, apply, "keep?") |
| `dmzctl confirm` | |
| (or: edit, `validate`, `apply --check`, `apply`, `confirm`) | |
| **2 commands, 3 to 5 flags** (or 4 commands and YAML) | **1 command, 0 flags** |

### e. Add a zone or a routed network

| Today | Proposed |
|---|---|
| edit `gateway.yml` (the zone block with the NIC's MAC, address, DHCP; or `remote_networks` and a route) | `dmzctl change zone add guest --nic MAC --address 10.50.0.1/24` (DHCP on by default) |
| `dmzctl validate`, `dmzctl apply --check` | or `dmzctl change route add 10.60.0.0/16 via 192.168.1.2` |
| `dmzctl apply` (plus `-e dmz_rename_links=true` for a new NIC) | |
| `dmzctl confirm` | |
| **4 commands, YAML, 1 to 3 flags** | **1 command, 1 to 2 flags** |

### f. Recover from a bad change

| Today | Proposed |
|---|---|
| Not confirmed yet: **wait** for the window (default 5 min); `dmzctl rollback` on the box refuses ("needs --host") | Not kept yet: `dmzctl undo` (now) |
| Already confirmed: `dmzctl backup list`, `dmzctl restore --last-good` (or `restore POINT`), `dmzctl confirm` | Already kept: `dmzctl undo` (back to the last good state, then "keep?"), or `dmzctl undo list` and `undo to POINT` |
| A takeover: `dmzctl host rollback` or `dmzctl bootstrap rollback` | A setup: `dmzctl undo` |
| **0 to 3 commands, 1 flag, three mechanisms** | **1 command, 0 flags, one mechanism** |

### g. Rotate a secret ([KEY-ROTATION.md](../admin/KEY-ROTATION.md))

| Today | Proposed |
|---|---|
| HA secret: `dmzctl bootstrap --rotate-ha-secret --no-takeover --yes` on the primary, `dmzctl bootstrap --join TOKEN --rotate-ha-secret --no-takeover --yes` on the backup | `dmzctl secret rotate ha` (on the primary; the backup gets it over the sync channel, or it prints a code for `secret rotate ha CODE` on the backup) |
| API token: `dmzctl bootstrap --new-token` | `dmzctl secret rotate token` |
| VPN tunnel key: `dmzctl vpn key rotate TUNNEL` | `dmzctl secret rotate vpn TUNNEL` (or unchanged under `vpn`) |
| **HA: 2 commands, 7 flags** | **HA: 1 or 2 commands, 0 flags** |

### h. Find out why the box is unhealthy

| Today | Proposed |
|---|---|
| `dmzctl status` (half a picture without root, "Kea not reachable") | `dmzctl status` (every area, red lines first, each naming the next command; asks for sudo when it needs it) |
| `dmzctl doctor`, `dmzctl test` | `dmzctl doctor` (checks, self-test and the journal lines of each failing unit) |
| `dmzctl routing status`, `dmzctl ha status`, `dmzctl dhcp status`, `dmzctl dns status`, `dmzctl ipv6 tunnel status` | `dmzctl status routing` (or any area) for the detail |
| `dmzctl journal show --since 2h` | `dmzctl doctor log` |
| `dmzctl diag --anonymize --out FILE` | `dmzctl doctor bundle` |
| An assistant: `dmz_status`, `dmz_test`, `dmz_get_config` | the same, plus the planned diagnosis tools (HA, tunnel, WAN lease, journal) |
| **5 to 10 commands, 2 to 4 flags** | **2 to 3 commands, 0 flags** |

### i. Hand the box to Terraform

| Today | Proposed |
|---|---|
| `dmzctl host check --tf-ready` | `dmzctl setup terraform` (checks readiness, writes the token, prints the bootstrap document) |
| `dmzctl provision terraform` (or `bootstrap --new-token`) | then `terraform init`, `plan`, `apply` (unchanged) |
| then `terraform init`, `plan`, `apply` | back to local: `dmzctl setup terraform --off` |
| back to local: `dmzctl unmanage --yes` | |
| **2 to 3 commands, 1 to 2 flags** | **1 to 2 commands, 0 to 1 flag** |

### j. Upgrade the package

| Today | Proposed |
|---|---|
| `pacman -Syu` (the package runs `dmzctl secrets migrate` itself) | `pacman -Syu` |
| `dmzctl migrate upgrade` when the config is still schema v1 (the validator says so) | `dmzctl status` (says when the schema needs `migrate schema`, and whether everything came back) |
| `dmzctl status`, `dmzctl doctor`, `dmzctl converged` | |
| **3 to 4 commands** | **1 to 2 commands** |

### Summary

| Scenario | Today: commands / flags | Proposed: commands / flags |
|---|---|---|
| a. single box | 13 / 2-4 | 4 / 0 |
| b. migrate and cut over | 12 / 8+ | 4 / 0 |
| c. VIP-HA pair (convert) | 15-17 / 12+ | 4-5 / 0 |
| d. port forward | 2 / 3-5 | 1 / 0 |
| e. zone or route | 4 / 1-3 + YAML | 1 / 1-2 |
| f. recover | 0-3 / 1 | 1 / 0 |
| g. rotate the HA secret | 2 / 7 | 1-2 / 0 |
| h. unhealthy box | 5-10 / 2-4 | 2-3 / 0 |
| i. Terraform | 2-3 / 1-2 | 1-2 / 0-1 |
| j. upgrade | 3-4 / 0 | 1-2 / 0 |

## 5. Open points for the owner

1. **Verb names.** `setup`, `status`, `change`, `undo`, `doctor`, `migrate`, `ha`, `help` (plus `secret`, `vpn`). Alternatives: `bringup` or `init` for
   `setup`; `apply` for `change`. *Recommended:* the names above. `setup` is the word admins already type; `change` reads as the task, while `apply` reads
   as the mechanism.
2. **`change` asks "keep this change?" on the terminal.** Without a terminal it does what `apply` does today (arms the timer, needs `change keep`).
   *Recommended:* yes. It removes the separate confirm from the everyday path and keeps the rollback window as the safety net.
3. **Object edits under `change`** (`change forward add`, `change zone add`), or as their own top-level commands (`forward add`). *Recommended:* under
   `change`, so every edit goes through the same validate, plan and keep steps and the main help stays at ten lines.
4. **`advanced` is a help section, not a prefix.** The commands are typed as today (`dmzctl conn top`), only listed under `dmzctl help advanced`.
   *Recommended:* a section. A prefix would break every script and add typing for no gain.
5. **webbs stays a separate binary** started only by `dmzctl setup`, with `dmzd-webbs install` replaced by `dmzctl change FILE`. *Recommended:* yes
   (it runs without privilege by design, R-WEB-16 and R-WEB-41).
6. **`dmz-setup` folds into `dmzctl setup`**, merging its dialog with the installer dialog and the takeover questions. *Recommended:* yes.
7. **How long the old names live.** *Recommended:* hidden aliases through 2.0, removed in 2.1. `apply`, `confirm` and `validate` could stay for good
   as aliases, since they are in every older document and in the admins' habits; decide whether they are permanent.
8. **What is MCP-only.** *Recommended:* nothing. `dmz-mcp` calls the same functions as the CLI; the planned diagnosis tools get a CLI form in
   `status` and `doctor`, so an admin without an assistant sees the same.
9. **The operations journal on by default.** It was the first command of the runbook and helped in the field; it holds no secrets. *Recommended:* on by
   default, `journal on/off` moves to advanced.
10. **The Ansible-era flags** (`--extra-vars`, `--tags`, `-e dmz_rename_links=true`). *Recommended:* drop them from the admin's help now; renaming
    becomes automatic when the configuration renames a NIC; keep them for the rig through the alias period.
11. **Root.** *Recommended:* a command that needs root stops at once with "run with sudo", except `status`, which shows what it can and says what it could
    not see and why. Build this first; it does not wait for the rest.
12. **Order of the build.** *Recommended:* (1) typo suggestions, the root rule and the short help (no command changes); (2) `change` and `undo`; (3)
    `status` and `doctor` merges; (4) `setup` (the biggest: nine entry points into one); (5) `migrate`, `ha convert` dialog, `secret rotate`; (6)
    aliases removed in 2.1. Each step updates the runbook and the how-tos and is measured (section 6).
13. **`vpn` gets its own review later** (70 flags, the largest area). *Recommended:* yes, after the rest; it has its own audience.

## 6. How the result is measured

The ten scenarios of section 4 become scripts for the local KVM bed ([tests/vm](../../tests/vm/README.md)): each scenario starts from the bed's stock Arch
image (or the pair image for c), so it runs without the rig and without root on the host.

- **Before:** the owner runs each scenario with today's commands, following only the docs. Recorded per scenario: the commands typed, the flags typed, every
  `--help` lookup, every typo or wrong command, the time to done, and whether the result was right (`status` all green, the change live).
- **After each build step** (open point 12), the same scenarios with the new commands, by the owner, from the docs only.
- **Pass:** the counts of section 4 or fewer; no `--help` lookup in scenarios a, d, f and h; no scenario needs a file copied between nodes or a MAC typed by
  hand; every failure message names the next command.
- **Automated guard:** the bed also runs each scenario non-interactively in a new `make vm-scenarios` target (the dialogs answered from a file), so a later change that
  adds a step shows up as a failing count, not as a surprise in the field.

## Appendix: every `dmzctl` command and its flags (build of 2026-11-25)

Generated from each command's `--help`. "group" rows have subcommands; the description is the first line of that command's own help.

| Command | Flags | What it says it does |
|---|---|---|
| `validate` | 1: `--peer` | validate gateway.yml |
| `apply` | 6: `--check` `--confirm-now` `--extra-vars` `--force-network` `--tags` `--window` | render and apply the config |
| `setup` | 0 | Run dmz-setup in-process. Its options go after `--`: dmzctl setup -- --edit |
| `status` | 0 | one-screen overview of links, services, HA, VPN |
| `monitor` | 0 | group: status, on, off |
| `monitor status` | 0 | show monitor mode and what it depends on (default) |
| `monitor on` | 4: `--dry-run` `--for` `--no-apply` `--persist` | enable conntrack accounting and timestamps |
| `monitor off` | 3: `--dry-run` `--no-apply` `--persist` | disable them again (cheaper forwarding) |
| `conn` | 0 | group: list, top, watch, stats, kill, drops |
| `conn list` | 6: `--dst` `--limit` `--port` `--proto` `--src` `--state` | current conntrack entries |
| `conn top` | 6: `--by` `--dst` `--port` `--proto` `--src` `--state` | busiest talkers |
| `conn watch` | 5: `--dst` `--port` `--proto` `--src` `--state` | live NEW/UPDATE/DESTROY events (ctrl-c to stop) |
| `conn stats` | 0 | table fill and conntrack counters |
| `conn kill` | 4: `--dst` `--port` `--proto` `--src` | delete matching entries (--port is the destination port) |
| `conn drops` | 3: `--port` `--since` `--src` | recent denied connections (dmz-drop log, rate-limited) |
| `dns` | 0 | group: reload, leases, status, reconcile, override, history, top, stats, flush |
| `dns reload` | 0 | have dnsdist re-read /etc/dmz/dns-overrides.lua (and the lease names) now |
| `dns leases` | 1: `--sync` | names the active DHCP leases get (zones with register_leases); --sync publishes them |
| `dns status` | 0 | the lease-names daemon: table hash, name and record counts, last reconcile, reloads |
| `dns reconcile` | 0 | have the lease-names daemon read Kea's leases now (repair step; normally event driven) |
| `dns override` | 0 | group: list, host, zone |
| `dns override list` | 0 | every override |
| `dns override host` | 0 | answer a name with fixed addresses (and the PTR that goes with it) |
| `dns override zone` | 0 | send a whole domain to other servers, or block it |
| `dns history` | 4: `--client` `--failed` `--name` `--since` | recent queries |
| `dns top` | 5: `--by` `--client` `--failed` `--name` `--since` | most queried names / busiest clients |
| `dns stats` | 1: `--raw` | resolver counters (kresctl metrics) |
| `dns flush` | 1: `--exact` | clear the resolver cache (all, or a name/subtree) |
| `dhcp` | 0 | group: status, leases, history, release, reserve |
| `dhcp status` | 0 | service, pool use, packet counters, HA state |
| `dhcp leases` | 5: `--active` `--expired` `--host` `--ip` `--mac` | current leases |
| `dhcp history` | 2: `--mac` `--since` | lease events from the Kea log |
| `dhcp release` | 0 | delete a lease |
| `dhcp reserve` | 5: `--dry-run` `--host` `--ip` `--mac` `--no-apply` | add a static reservation (edits gateway.yml, then applies) |
| `addr` | 0 | group: list, add, rm |
| `addr list` | 0 | all addresses by zone |
| `addr add` | 3: `--dry-run` `--no-apply` `--vip` | add a secondary and/or shared address |
| `addr rm` | 3: `--dry-run` `--no-apply` `--vip` | remove a secondary or shared address |
| `fw` | 0 | group: show, counters, snat, forward |
| `fw show` | 1: `--all` | print the loaded nftables ruleset (table inet dmz) |
| `fw counters` | 2: `--chain` `--nonzero` | per-rule packet/byte counters, busiest first |
| `fw snat` | 0 | group: list, add, rm |
| `fw snat list` | 0 | (no description in its help) |
| `fw snat add` | 4: `--dry-run` `--from` `--no-apply` `--wan-ip` | LAN host/network -> fixed outbound WAN address |
| `fw snat rm` | 3: `--dry-run` `--from` `--no-apply` | remove a pin |
| `fw forward` | 0 | group: list, add, rm |
| `fw forward list` | 0 | (no description in its help) |
| `fw forward add` | 7: `--dry-run` `--no-apply` `--port` `--proto` `--to` `--to-port` `--wan-ip` | forward WAN proto/port to a LAN host |
| `fw forward rm` | 5: `--dry-run` `--no-apply` `--port` `--proto` `--wan-ip` | remove a forward |
| `ha` | 0 | group: status, history, failover, takeback, rate-reset, maintenance, pair, convert, sync |
| `ha status` | 0 | role, VRRP state, shared addresses, peer, conntrackd |
| `ha history` | 1: `--json` | the role changes of this node since boot, with the inferred cause (--json: the raw lines) |
| `ha failover` | 1: `--wait` | demote this node so the peer takes over |
| `ha takeback` | 1: `--reset` | shared WAN port: make the primary the active node now (--reset: arm automatic takeback again) |
| `ha rate-reset` | 0 | clear the role-change limiter (R-HA-30, every HA node) after it stopped automatic takeback |
| `ha maintenance` | 0 | demote (on) or restore (off) this node |
| `ha pair` | 3: `--show-key` `--timeout` `--yes` | Run it on both nodes at about the same time. Each prints the peer's key fingerprint and a six-digit code; the codes ... |
| `ha convert` | 20: `--force` `--ha-net` `--ha-nic` `--ha-vlan` `--no-preempt` `--out-dir` `--preempt` `--primary-lan` `--primary-wan` `--secondary-ha-mac` `--secondary-hostname` `--secondary-lan` `--secondary-lan-mac` `--secondary-wan` `--secondary-wan-mac` `--shape` `--takeback-delay` `--vrid` `--wan-dhcp` `--witness` | Reads the standalone gateway.yml of this node (-c FILE), which becomes the PRIMARY, and writes gateway.primary.yml ... |
| `ha sync` | 0 | group: status, off, on |
| `ha sync status` | 0 | is sync on, and what did the last push and key sync do |
| `ha sync off` | 1: `--reason` | switch sync off on this node: nothing is pushed to it, it pushes nothing, it pulls no keys; the drift is shown as ... |
| `ha sync on` | 0 | switch sync back on |
| `ipv6` | 0 | group: tunnel |
| `ipv6 tunnel` | 0 | group: status, update |
| `ipv6 tunnel status` | 0 | device, route, broker reachability, last update |
| `ipv6 tunnel update` | 1: `--if-changed` | tell the broker our IPv4 address |
| `shaping` | 0 | group: status, sample |
| `shaping status` | 0 | configured rates, qdiscs, IFB device, seen-up-to peak |
| `shaping sample` | 0 | record one reading of the WAN counters (run by a timer) |
| `vpn` | 0 | group: status, init, ns, ping, trace, request, client, site, policy, key, access, explain, map |
| `vpn status` | 1: `--ns` | tunnels, peers, handshakes, traffic |
| `vpn init` | 7: `--address` `--dry-run` `--endpoint` `--no-apply` `--port` `--transit` `--tunnel` | create a VPN namespace (optionally with its first tunnel) |
| `vpn ns` | 0 | group: list, shell, exec |
| `vpn ns list` | 0 | namespaces and their state |
| `vpn ns shell` | 0 | a shell inside a namespace |
| `vpn ns exec` | 0 | run a command inside a namespace |
| `vpn ping` | 1: `--count` | ping a host from inside a namespace |
| `vpn trace` | 0 | trace a host from inside a namespace |
| `vpn request` | 0 | group: import, add, list, show, approve, deny |
| `vpn request import` | 0 | store a request blob from a client |
| `vpn request add` | 4: `--comment` `--name` `--pubkey` `--tunnel` | register a public key by hand (phones, devices without dmz-client) |
| `vpn request list` | 0 | pending requests |
| `vpn request show` | 0 | one pending request |
| `vpn request approve` | 9: `--dry-run` `--internet` `--ip` `--no-apply` `--out` `--policy` `--psk` `--tunnel` `--yes` | add the peer and produce the response blob |
| `vpn request deny` | 0 | discard a pending request |
| `vpn client` | 0 | group: list, show, rm, rotate |
| `vpn client list` | 0 | clients |
| `vpn client show` | 0 | one client |
| `vpn client rm` | 2: `--dry-run` `--no-apply` | remove a client |
| `vpn client rotate` | 3: `--dry-run` `--no-apply` `--pubkey` | replace a client's public key |
| `vpn site` | 0 | group: add, list, show, rm |
| `vpn site add` | 13: `--address` `--asn` `--bird` `--dry-run` `--endpoint` `--ip` `--isolate` `--no-apply` `--ns` `--port` `--pubkey` `--remote` `--tunnel` | add a site |
| `vpn site list` | 0 | sites |
| `vpn site show` | 1: `--remote` | one site |
| `vpn site rm` | 2: `--dry-run` `--no-apply` | remove a site |
| `vpn policy` | 0 | group: show, set |
| `vpn policy show` | 1: `--peer` | a policy |
| `vpn policy set` | 12: `--add-inbound-rule` `--add-rule` `--default` `--del-inbound-rule` `--del-rule` `--dry-run` `--egress-ip` `--inbound-default` `--internet-allow-private` `--no-apply` `--peer` `--position` | change a policy (rules are numbered from 1, see `policy show`) |
| `vpn key` | 0 | group: show-public, rotate |
| `vpn key show-public` | 0 | the public key of a tunnel |
| `vpn key rotate` | 3: `--force` `--keep-old` `--no-apply` | new server key for a tunnel |
| `vpn access` | 1: `--internet` | who can reach what (LAN / internet / other tunnels) |
| `vpn explain` | 4: `--from` `--port` `--proto` `--to` | evaluate one flow against the compiled policy |
| `vpn map` | 1: `--format` | draw namespaces, tunnels and peers |
| `confirm` | 0 | confirm the apply that waits for it (cancels the rollback timer) |
| `converged` | 0 | has the node settled: nothing waits, the plan is empty, HA is up (exit 0 yes, 1 no with reasons; never waits) |
| `backup` | 0 | group: create, list, show, prune |
| `backup create` | 1: `--reason` | take a restore point now |
| `backup list` | 0 | list the restore points: name, time, reason |
| `backup show` | 0 | print the manifest of a point |
| `backup prune` | 0 | apply the retention now |
| `restore` | 2: `--last-good` `--yes` | dmzctl restore POINT \| --last-good [--yes]: put the gateway.yml of a restore point back and apply it. |
| `diagram` | 2: `--format` `--out` | dmzctl diagram [FILE] [--format archify] [--out F]: the architecture of the validated config as Archify JSON |
| `emergency` | 1: `--from` | group: listen-on, off, status |
| `emergency listen-on` | 3: `--address` `--for` `--from` | open the listener |
| `emergency off` | 0 | close the listener and revert everything |
| `emergency status` | 0 | show the open listener |
| `features` | 1: `--json` | dmzctl features [FILE] [--json]: lists what the validated config uses (configured), what it does not ... |
| `help` | 0 | With no topic, lists the topics. The texts are part of the binary (R-CLI-59). |
| `motd` | 0 | Prints the short message shown at a console login: how to bootstrap, how to open an emergency listener, the webbs ... |
| `installer` | 0 | group: enable, disable, status, shell, dialog |
| `installer enable` | 2: `--for` `--force` | create the account (bare box only) |
| `installer disable` | 0 | remove the account, its home, sudoers entry, ssh drop-in and timer |
| `installer status` | 0 | is the account enabled |
| `installer shell` | 0 | what the account's login shell runs: the installer dialog |
| `installer dialog` | 1: `--out` | A text dialog for a box that is still bare: device style, the NIC of each role, addresses, VLANs and bonds, host ... |
| `probe` | 0 | group: enable, disable, status |
| `probe enable` | 3: `--for` `--key` `--key-stdin` | create the login with one public key |
| `probe disable` | 0 | remove the login, its key file, ssh drop-in and timer |
| `probe status` | 0 | is the login enabled |
| `host` | 0 | group: check, adopt, takeover, status, confirm, rollback, probe |
| `host check` | 2: `--from` `--tf-ready` | what stands in the way of dmzd (read-only); --tf-ready: is the box ready for Terraform |
| `host adopt` | 2: `--force` `--write` | a draft gateway.yml from the running network |
| `host takeover` | 3: `--keep` `--rename-links` `--window` | hand the interfaces to dmzd under a dead-man timer |
| `host status` | 0 | the state of the last takeover (R-CLI-54) |
| `host confirm` | 0 | keep the takeover: cancel the timer, mask NetworkManager |
| `host rollback` | 0 | undo a waiting takeover now, without waiting for the timer |
| `host probe` | 0 | print this box's hardware and NIC facts as one JSON object (read-only; the forced command of the probe login, R-WEB-58) |
| `takeover` | 8: `--address` `--dry-run` `--hostname` `--keep` `--lan` `--no-auto-confirm` `--replace` `--window` | dmzctl takeover: from a base-installed Arch box to dmzd managing it, in one command (R-CLI-70 to R-CLI-72). |
| `journal` | 0 | group: on, off, status, show |
| `journal on` | 0 | switch the journal on (root) |
| `journal off` | 0 | switch the journal off (root); the files already written stay |
| `journal status` | 0 | is it on, since when, and where the files are |
| `journal show` | 3: `--json` `--op` `--since` | print the journal (newest last) |
| `migrate` | 0 | group: opnsense, check, upgrade |
| `migrate opnsense` | 13: `--force` `--ha-lan-vip` `--ha-mac` `--ha-role` `--ha-vlan` `--ha-wan-vip` `--ha-zone-vip` `--import-secrets` `--in` `--mac` `--name` `--node` `--out` | OPNsense or pfSense config.xml to gateway.yml and a report |
| `migrate check` | 3: `--no-live` `--sense` `--verbose` | Compares the OPNsense or pfSense export (as `migrate opnsense` would convert it), gateway.yml (`dmzctl -c FILE ... |
| `migrate upgrade` | 1: `--out` | Changes the schema_version line of a v1 gateway.yml to 2 and nothing else (R-MIG-21): comments and layout stay. A ... |
| `routing` | 0 | group: status |
| `routing status` | 0 | OSPF neighbours and the BIRD route count |
| `secret` | 0 | group: generate, set, check, migrate |
| `secret generate` | 3: `--bytes` `--force` `--kind` | write random material to a new 0600 file |
| `secret set` | 1: `--force` | store a value typed on a terminal (refused without one) |
| `secret check` | 1: `--json` | list the secret files the config needs, with their state |
| `secret migrate` | 0 | dmzctl secret migrate [-c FILE]: R-SEC-41. Moves the secret files of the old flat layout (/etc/dmz/ha.secret, ... |
| `secrets` | 0 | group: migrate |
| `secrets migrate` | 0 | dmzctl secret migrate [-c FILE]: R-SEC-41. Moves the secret files of the old flat layout (/etc/dmz/ha.secret, ... |
| `expire` | 0 | group: list, run |
| `expire list` | 0 | the pending expiries (default) |
| `expire run` | 0 | revert every switch whose time has come (the daemon does this by itself) |
| `unmanage` | 1: `--yes` | dmzctl unmanage: remove the Terraform-managed marker (/var/lib/dmz/managed). After it dmzctl apply and edit work ... |
| `config` | 0 | print the config of the remote dmzd (needs --host) |
| `plan` | 0 | show the change plan of the config against the host (needs --host) |
| `rollback` | 0 | roll back a pending apply (needs --host) |
| `diag` | 5: `--anonymize` `--keep-map` `--out` `--sample` `--strict` | Collects the system, CPU, memory, interrupt, network device, conntrack, sysctl and dmzd state into a .tar.gz with a ... |
| `bootstrap` | 17: `--dry-run` `--export-pairing` `--join` `--keep` `--new-token` `--no-takeover` `--primary` `--rename-links` `--replace-keys` `--role` `--rotate-ha-secret` `--ssh-identity` `--ssh-user` `--status` `--ttl` `--window` `--yes` | group: rollback |
| `bootstrap rollback` | 0 | undo a takeover that waits for its confirm now, without waiting for the timer |
| `webbs` | 0 | group: on, off, status |
| `webbs on` | 2: `--for` `--listen` | dmzctl webbs on [--listen ADDR:PORT] [--for DURATION]: starts dmzd-webbs as the transient unit dmz-webbs for ... |
| `webbs off` | 0 | stop webbs mode |
| `webbs status` | 0 | is webbs mode on, and is pairing on |
| `provision` | 0 | group: start, off, reinsert, status, terraform |
| `provision start` | 2: `--address` `--for` | start provisioning mode (refreshes the window when it is on) |
| `provision off` | 0 | end provisioning mode (idempotent) |
| `provision reinsert` | 0 | put the firewall opening of webbs back after an apply rebuilt the ruleset (run by the apply) |
| `provision status` | 1: `--json` | what a browser or workstation needs |
| `provision terraform` | 1: `--address` | create the apply token and print the bootstrap document |
| `doctor` | 2: `--json` `--no-probe` | Exit 0: every check passes. Exit 1: warnings only. Exit 2: at least one defect (an alert). A key that differs ... |
| `test` | 1: `--json` | Runs the self-test checks (R-CLI-44 to R-CLI-46), or only those named. Exit 0: no check failed (a check that does ... |
| `completion` | 0 | Prints a bash completion script for dmzctl on stdout: source <(dmzctl completion bash). The packages install it ... |
