# report-115: A second node cannot be brought up from a half-configured state: the missing HA secrets, the unrenamed HA NIC and the pairing token form a circle

- **Status:** open. Partly fixed in 2.1.62 (what the commands say, and the token); the circle is broken in 2.1.64 (HA held, R-APPLY-10); the items under *Not done* remain. A case study of early-setup failures: keep it.
- **Found:** 2026-12-08, two field units (a vip-ha pair, first setup), dmzd 2.1.60 and 2.1.61. Every address, MAC, host and user name is left out of this file (the repository is public); `node A` is the primary, `node B` the secondary.
- **Area:** `internal/apply/secrets.go` (the HA secret gate), `internal/apply/links.go` (the rename engine, run only by an apply), `internal/ctl/bootstrap` (steps, token, `--join`), `internal/ctl/hapeer` (`ha peer setup`, `ha peer recover`), `internal/ctl/iface`, `internal/ctl/hactl` (`ha pair`)
- **Requirements:** R-CLI-103 (bootstrap), R-APPLY-21 and R-LINK-5 (renames only with `dmz_rename_links`), R-APPLY-63 and R-SEC-16 (the secrets), R-CLI-52 F7 (a NIC with another name stops the apply), R-CLI-108 to R-CLI-111 (`iface`), R-HA-52 to R-HA-55 (seal, recover). No requirement says that a half-configured node can always be taken forward; that is [Q-CLI-23](../docs/decision/Q-CLI-23.md).
- **Severity:** high. It stopped the first vip-ha pair in the field for most of a day. No data was lost and the first node kept working; the second node could not be finished by any dmzctl command, and the admin had to reason out the order from error messages.

## What happens

Node B (the secondary) has a confirmed takeover. Its `wan` and `lan` NICs are renamed (`wan0`, `lan0`) and up. Its HA NIC is still `ens20`, down, with no address, and there are no HA secrets on it. Every command that could fix one of these needs another to be fixed first:

    apply (even with -e dmz_rename_links=true)
        refuses: the HA secret and the sync key are missing
    secrets come from:  bootstrap --join TOKEN   (pulls them from node A over ssh)
        TOKEN is printed by node A's bootstrap ... not shown (see Cause 3)
    pair (ha pair) needs: the HA NIC renamed and up, the secrets, the pins
    the HA NIC is renamed and configured only by: an apply
    ha peer setup needs: the pair converged, one node MASTER, the other BACKUP

So: no secrets, no apply; no apply, no HA NIC; no HA NIC, no pair; and the only way to get the secrets (the join) needed a token the primary did not show. The same refusal is also what a hand repair runs into: renaming the NIC with `ip link set` leaves it without its networkd files and address, which only the apply writes, so the hand repair needs the same apply (the owner: "I would have to manually set the interface ip address as well").

## Timeline and evidence (redacted)

1. **2026-12-04 to 12-07.** Node B was set up as a standalone and taken over (`host takeover`, confirmed 2026-12-07, `host status` = `confirmed`). At that time its configuration named `wan` and `lan` only. `applied.json` is dated 2026-12-07.
2. **2026-12-07.** `dmzctl bootstrap` on node A (primary) issued a pairing token and stopped at `linkpair` (report-114, fixed in 2.1.59). The token was written to `/var/lib/dmz/bootstrap/pairing.json` and not shown. `bootstrap --join` was tried on node B at some point; node B has no `/var/lib/dmz/bootstrap` directory today, and what was tried is not recorded.
3. **2026-12-08, 16:22 and 16:23.** `node.yml` and `dmzd.yml` on node B were edited to add `ha:` (the HA NIC matched by its MAC, `name: ha0`). No apply has run since.
4. `dmzctl ha pair` on node B:

        /etc/dmz/dmzd.yml is invalid:
          - ha.vip.lan: required
          - ha.vip.wan: required for HA with a gateway-mode WAN

   Fixed by the admin by hand (the `ha.vip` block). There is no command that writes it; `ha add --shape vip` is not built.
5. `dmzctl iface list` on node B:

        ens20   DOWN   <mac>  ha (ha0)
        lan0    UP     <mac>  lan
        wan0    UP     <mac>  wan

   `ha (ha0)` was read as "assigned and settled". It meant: the configured name is `ha0`, the kernel name is `ens20`, a rename is wanted and nothing has made it (fixed in 2.1.61: `ha (renamed to ha0)`).
6. `dmzctl iface assign ens20 help` and `iface assign ens20 na` answered only `no role "ens20"` (the role comes first; fixed in 2.1.61, the refusal names the order). `iface assign ha ens20` answered `no change`: the MAC in `node.yml` already matched. The assignment was right; the missing step was the rename, and `iface assign` does not rename.
7. `dmzctl ha peer setup <login>@<node B>` on node A: the host key was confirmed, a wrong first password was refused, then (after node B answered with its facts) `node A is in FAULT: fix the pair first (dmzctl ha status)`. `ha peer setup` is the last step of the journey and was run before the steps it depends on; it asks for two passwords before it checks the gate, and the FAULT line does not say why.
8. `dmzctl host status` on node B: `confirmed`, `addresses` of the takeover record the node's WAN address and a LAN address that is not the one `lan0` has now. Inference: the LAN address of node B changed after the takeover (standalone address, then the secondary's own); `host status` shows the takeover-time record without saying so.
9. `dmzctl bootstrap --dry-run` on node B was correct and helpful:

        ok  preflight  8 checks, nothing in the way
        ok  config     ... exists (never overwritten)
        ok  validate   valid, role secondary
        refused  secrets  the HA secret /etc/dmz/ha/vrrp.secret is missing: on the primary run `dmzctl bootstrap`, then here `dmzctl bootstrap --join TOKEN`

   `/etc/dmz/ha` was empty; there was no `/var/lib/dmz/bootstrap`; `ha seal status` = off.
10. `dmzctl apply -e dmz_rename_links=true` on node B:

        warning: secret /etc/dmz/ha/vrrp.secret (ha.auth_pass_file) is missing; ... (R-APPLY-63: a warning in this release, an error later)
        warning: secret /etc/dmz/ha/sync.key (ha.sync_key_file) is missing; ... (R-APPLY-63: a warning in this release, an error later)
        localhost : ok=1 changed=0 unreachable=0 failed=1 ...
        dmzctl: HA secret file /etc/dmz/ha/vrrp.secret is missing, or is a symbolic link or not a regular file (...). On the primary dmz-setup generates it; on the secondary create it with the same secret (umask 077; echo SECRET > /etc/dmz/ha/vrrp.secret).

    The warnings call a missing secret harmless for this release; the same run then fails on it. The closing advice names `dmz-setup` (a tool that builds `gateway.yml`; the units are set up with `bootstrap` now, and whether `dmz-setup` still makes the secret was not checked) and `echo SECRET`, which puts a secret on a command line.
11. `ip -br link` on node B: `wan0` and `lan0` UP, `ens20` DOWN with no carrier flag, `ha0` absent. This is the state the takeover leaves for a NIC that was not in the configuration when it ran.
12. `dmzctl ha peer recover --via <login>@<node A>` on node B (built the same day): correct diagnosis, with three defects in its plan (it said `iface assign ha0 NIC`, which is refused because the role is `ha`; it told the admin to assign a NIC that was already assigned instead of renaming it; its banner called node A "the secondary"). The plan did say to take the pairing token from node A, and `pairing.json` was there.
13. `dmzctl bootstrap` on node A did not show the token to the admin on any run that was tried ("when we run the bootstrap it never shows the joining key"). Found in code: the token was shown only at the end of a successful or apply-phase-refused run, and only when it was valid and unused. A refusal in the plan phase, a token already marked used (a join that stopped halfway leaves it so), and an expired token all printed nothing; the plan said `a secondary paired at ...` with no way forward. Not confirmed which of these happened on node A.
14. `dmzctl apply` on node B again (2.1.61): the same refusal, now without the warnings.

## Causes

1. **The secrets gate runs before everything, including a rename.** `internal/apply/secrets.go` refuses an apply when `ha.auth_pass_file` or the sync key is missing. A rename needs neither, but it runs only inside an apply (`dmz_rename_links` is an apply option; `host takeover --rename-links` is the other path), so a node without secrets cannot rename its HA NIC.
2. **A NIC added to the configuration after a takeover is never renamed or configured.** The takeover renames what the configuration names at that moment. A NIC added later is picked up only by an apply, with the rename option, from the console. Nothing says so: `iface assign` writes the MAC and stops; `iface list` showed `ha (ha0)`.
3. **The primary's token was invisible in the cases that matter** (report-114, and the cases in 13). The secondary's join needs it and nothing else on the primary gives it.
4. **Wording sent the admin the wrong way** in four places: the warning that said "warning" before an error, the closing advice that sends the admin to `dmz-setup` and `echo SECRET` instead of `bootstrap` and `secret set`, `ha peer recover`'s `ha0`, and `ha peer setup`'s FAULT that does not say why or which step is missing.
5. **No command writes `ha.vip`**, so a node converted to vip-ha by hand fails `ha pair` on validation first. `ha add --shape vip` is planned (Q-CLI-22) and not built.
6. **State from earlier tries is not visible.** What a stopped join left (a used token, no join record), what the takeover recorded (addresses of a past moment), and which of the files in `/etc/dmz` are old (`node.yml.bak`, a legacy `gateway.yml`) are found only by listing directories. There is no single read-only report of them (Q-CLI-23).

## Expected

A half-configured node can always be taken forward by a short, ordered series of commands, each of which says what it needs first and does not depend on the thing it is meant to repair. In particular: an HA NIC that is in the configuration is renamed and brought up without the pair's secrets; the pairing token is always shown, or the reason there is none and the command that makes one; and a refusal names the step that is missing, not only the one that was reached.

## Reproduction

1. Take over a standalone node with a configuration that names `wan` and `lan` only.
2. Add `ha:` with an HA NIC (matched by MAC, named `ha0`) and the `ha.vip` block to `node.yml` and `dmzd.yml`, role secondary. Leave `/etc/dmz/ha` empty.
3. `sudo dmzctl apply -e dmz_rename_links=true`: refused on `vrrp.secret`. `sudo dmzctl iface assign ha <nic>`: no change. `sudo dmzctl ha pair`: no pair key. The NIC keeps its kernel name and stays down.
4. On the primary, have an earlier join consume the token (or let it expire), then run `sudo dmzctl bootstrap`: no token is shown (before 2.1.62).

## Where in the code

- `internal/apply/secrets.go`: the missing-HA-secret refusal, before the link step.
- `internal/apply/links.go`: the rename, reached only from an apply.
- `internal/ctl/bootstrap/bootstrap.go`: `main()` (plan phase `return 1` before 2.1.62), `pairing()`, `summary()`.
- `internal/ctl/iface/iface.go`: `runAssign` writes the MAC only; no rename.
- `internal/ctl/hapeer/link.go` around line 308: the FAULT refusal; the session is opened before the gate is read.
- `internal/ctl/hapeer/recover.go`: the plan text.

## Fix and test

Done (all on master by 2.1.62):

- `iface assign` names the order and the role a NIC holds (R-CLI-109; `TestAssign_RCLI109_Refusals`); `iface list` says `renamed to NAME` (R-CLI-108; `TestList_RCLI108_OneLinePerNic`).
- The warning for the HA secret files says what happens without them (R-APPLY-63; `TestUnsetSecrets_RAPPLY63_HASecretsSayHAIsHeld`).
- `ha peer recover` says the role `ha`, names the rename for a NIC that exists under its kernel name, and calls the other node "the other node" (R-HA-54; `TestRecover_RHA54_DiagnosisItemsAndExit`).
- The primary always says what became of the pairing token, also on a plan-phase refusal (R-CLI-103; `TestBootstrap_Report114_NoTokenSaysWhyAndHow`, `TestBootstrap_Report114_PlanRefusalStillShowsTheIssuedToken`).
- Raised: [Q-CLI-23](../docs/decision/Q-CLI-23.md), restarting a failed or half-finished takeover, bootstrap or pairing.

- `dmzctl iface rename [ROLE]` renames the NICs whose configured name differs from the kernel's, by MAC, at runtime, with no apply and no secrets (R-CLI-113; 2.1.63).
- **The circle is broken (2.1.64).** A missing HA secret or sync key no longer stops the apply: it holds the HA component (keepalived, conntrackd, the guard) and applies everything else, the HA NIC's rename, networkd files and address included, and says `HA held: ...` with the way to the secrets (R-APPLY-10; `TestSecret_RAPPLY10_MissingHoldsHAOnly`; Q-CLI-23, decided in part). A secret that exists but is unsafe still refuses. Every join hint (the apply's, bootstrap's `secrets` step, `ha peer recover`) names `--join TOKEN --primary ADDR` for a node whose HA link is not up. The closing advice of the HA secret error no longer names `dmz-setup` or `echo SECRET`.

The way through for node B is now: `dmzctl apply -e dmz_rename_links=true` (HA held; the HA NIC is renamed and addressed), `dmzctl bootstrap` on node A for the token, `dmzctl bootstrap --join TOKEN` on node B (`--primary ADDR` if the HA link is still not up), `dmzctl apply` (HA starts), `dmzctl ha pair`.

**Field resolution (2026-12-09, 2.1.65).** The pair was finished. The owner's command history, in order (owner: "it did ultimately work. It resolved,
allowd me to establish the setup, and finally sync'd, then it required a peer setup. After the bootstrap, both nodes needed an apply to setup the tunnel,
and the peer setup estalibhsed the tunnel"):

- Node A: `bootstrap --new-token`, `ha seal off`, `bootstrap`, `doctor`, `ha peer setup USER@B` (too early), `apply --check`, `apply`, `host confirm`,
  `confirm`, `doctor`, `ha peer`, `ha peer status`, `ha peer`, `ha peer setup USER@B` (this one built the tunnel), `doctor`, `confirm`.
- Node B: `bootstrap --join TOKEN --ssh-user USER` (twice), `doctor`, `apply`, `confirm`, `doctor`, `confirm`, `doctor`.

The working order is: token on A, join on B, **apply on both**, then `ha peer setup` from A. What it still cost:

- `ha seal off` was needed on A before `bootstrap`; nothing in the token or join path names it in advance.
- `ha peer setup` was run before the apply on either node and had to be run again; it should refuse up front and name the missing apply (the *order* lesson below).
- The join failed first because 2.1.64 was still installed: it logged in only as root with a key (report-116, *Field evidence*). The workaround copied the admin's private key into root's `.ssh`.
- `confirm` and `host confirm` were each run more than once, with `doctor` between: the admin could not tell what was still waiting for a confirm.
- Neither the join nor the apply that follows it says that `ha peer setup` is the next step.

Not done:

- An `iface add`/`assign` that renames and configures by itself (Q-CLI-22).
- `ha add --shape vip`, the pair-ending command, and a read-only diagnosis of every leftover (Q-CLI-23 option A).
- `ha peer setup` checks its gate after the passwords, and its FAULT line gives no reason.
- `host status` shows takeover-time addresses without saying so.

## What the case shows (for the setup design)

- **Order is part of the interface.** The journey is secrets, then NICs, then apply, then pair, then peer setup. A command that is run out of order should say which earlier step is missing, before it asks anything of the admin.
- **A repair path must not need the thing it repairs.** Each of the three prerequisites (secrets, NIC, token) was reachable only through one of the others.
- **A takeover is a snapshot.** What is added to the configuration afterwards has no path to being applied unless the admin knows to run an apply with a rename option from the console.
- **Say what a word means.** `ha (ha0)` was true and unreadable; `warning` before an error cost an hour.
- **A read-only report beats a repair.** `bootstrap --dry-run` and `ha peer recover` were the two commands that moved the case forward.

## Related decisions

[Q-CLI-22](../docs/decision/Q-CLI-22.md) (iface verbs, seal, recover, names), [Q-CLI-23](../docs/decision/Q-CLI-23.md) (restart a failed or half-finished takeover), report-114 (the token on a refused run), report-49 and report-50 (the same family: a zone or standalone-to-pair procedure that the plain apply refused).
