# The layered state of a node: one model, holds instead of stops, one way forward

Status: decided (Q-CLI-24, option C, 2026-12-09); being built in the order below. Written 2026-12-09 after the report-115 and report-116 field case, from a survey of every refusal in the
apply path, every setup command's preconditions and every state marker (file:line evidence below; the survey itself is not committed).

Owner, 2026-12-09: "What I am concerned about is that we have built a finite state machine without properly dealing with it. [...] A fault in
higher layers blocks us from dealing with the lower layers. [...] I want to avoid the admin needing 1,000 tedious commands, but I also don't want
an admin in crisis to have a blocked deployment due to confusion. The information we're providing looks 2 dimension, but it's a multi-layered
matrix of opertions."

## What is there today

dmzd has two state machines and models neither.

- **The lifecycle of a node and of a pair**: bare, configured, taken over, confirmed, secrets present, joined, link-paired (`ha pair`), admin
  overlay linked (`ha peer setup`), sealed.
- **The health of each layer on a node**: are the NICs named, is the network up, which firewall is loaded, which daemons run, is HA running.

Both are spread over about 40 markers: files under `/var/lib/dmz`, `/run/dmz` and `/etc/dmz`, transient systemd timers, and the presence of the
`inet dmz` table. About a dozen commands each read their own subset and decide alone:

- `bootstrap` is the only command that plans a next step. It does not look at a pending apply, the seal, maintenance, provisioning or the
  Terraform marker.
- `doctor` does not report the takeover, a pending apply, the seal, `pairing.json`, `joined.json` or `inet dmz`.
- `status`, `host status`, `ha peer recover`, `converged`, `selftest` and the motd each show a different slice.

No command answers "where is this node, and what is the next step".

The apply is a single pipeline that stops at the first failure (R-APPLY-28, `internal/apply/engine.go:162-321`): hold, network, link preflight,
then firewall, dhcp, dns, time, bird, vpn and ha in turn. A failure in dhcp stops dns, bird, vpn and ha. In front of the pipeline, gates that
belong to one layer stop every layer: validation of the whole document, the secret checks and the NIC-name preflight. R-APPLY-10 (2.1.64,
HA held) was the first exception, and it is the pattern this note generalizes.

## The stack

Dependencies point down: each layer needs the layers below it, never the ones above.

| # | Layer | Owns | Written by | Its markers |
|---|---|---|---|---|
| L0 | OS and packages | distro, packages, runtime directories | the packages, the apply's `packages` step | none of its own |
| L1 | Ownership | dmzd manages the box: takeover, Terraform | `host takeover`, `host confirm`, Terraform, `unmanage` | `takeover-status.json`, timer `dmz-takeover-rollback`, `takeover-before/`, `managed` |
| L2 | NICs | role to NIC by MAC, kernel names | `iface assign`, `iface rename`, `.link` files | node.yml `match.mac`, `/sys/class/net` |
| L3 | Network | networkd files, addresses, sysctl, virtual links | apply (system, network) | `*-dmz-*` networkd files, `sysctl-dangerous.json` |
| L4 | Hold firewall | the ruleset loaded first | apply (hold) | `nftables.hold`, nftables drop-in |
| L5 | Main firewall | `inet dmz` | apply (firewall) | `nftables.nft`, table `inet dmz` |
| L6 | Services | kea, dns, time, vpn, bird | apply (dhcp, dns, time, vpn, bird) | units, `/etc/dmz/wg`, `/etc/dmz/vpn` |
| L7 | HA on this node | keepalived, conntrackd, guard, secrets | apply (ha), `bootstrap` | `ha/vrrp.secret`, `sync.key`, `/run/dmz/ha.*` |
| L8 | The pair | token, join, pin, seal | `bootstrap`, `--join`, `ha pair`, `ha seal` | `pairing.json`, `joined.json`, `ha/peer.json`, `seal.json` |
| L9 | Admin overlay | the API between the nodes | `ha peer setup` | `admin:` in node.yml, `api-tokens.json`, `ha-peer/state.json` |

Two cross-cutting states change what every layer may do:

- **The confirm windows.** There are two, each with its own command: the takeover's dead-man timer (`host confirm`) and the daemon's apply window
  (`confirm`).
- **Locks and switches**: the apply lock, maintenance, sync off, emergency, provisioning.

## The rule

> A fault in layer N holds the layers above N that depend on it. It never stops a layer at or below N, and never a sibling layer that does not depend on it.
> Every refusal names its layer and the one command that clears it.

An admin in a crisis then needs one fact: the lowest layer that is not OK. They fix that layer, and everything above it follows.

## Where the rule is broken today

| Gate | Where | What it stops that it should not |
|---|---|---|
| Validation of the whole document | `internal/cli/core.go:123-131` | A bad VPN key or DHCP pool refuses the network and firewall apply. A typo high in the stack locks the console admin out of L2 to L5. |
| NIC-name preflight | `engine.go:267`, `links.go:384` | One unrenamed NIC refuses every component except bird, including `--tags dns` and `--tags vpn` on NICs that are named. |
| Unsafe secret modes (HA, IPsec PSK) | `secrets.go:56-103` | A `chmod` slip on an L6 or L7 file refuses the L3 to L5 apply, also with `--tags network`. |
| One component's failure | `engine.go:279-288` | DHCP failing to start stops dns, bird, vpn and ha. |
| Seal | `bootstrap.go:325-333` and others | Correct as L8 protection. In the field, `ha seal off` was needed on the primary before `bootstrap`, yet the code checks the seal only for `--join` and `--rotate-ha-secret`. The cause is not known yet (open item below). |
| Two confirms | `host.go:624`, `cli/daemon.go:298` | The admin cannot tell which one is waiting. After a takeover, `dmzctl confirm` says "the daemon is not running", or "no apply is waiting". The field history runs `confirm` and `host confirm` several times, with `doctor` in between. |

## Defects found by the survey (independent of the decision)

1. **A `--tags` apply is recorded as a full apply.** It is written to `applied.json` and as the last-good restore point
   (`internal/cli/core.go:202-206`). An `undo --last-good` can then restore a state that had only the network layer applied.
2. **A reboot inside the takeover window strands the takeover.** The dead-man timer is a transient unit (`host.go:541`), so after a reboot nothing
   rolls back. `host confirm` then says "no takeover is waiting", and `host.Managed` is false (`host.go:266-271`), so `bootstrap` plans the
   takeover again. Nothing reports this state.
3. **`ha peer setup` asks before it checks.** It asks for the ssh and sudo passwords before it checks this node's own daemon, pending apply,
   convergence and pin (`hapeer/link.go:266-331`). On a FAULT it does not say which check failed (report-115).
4. **`ha add` changes the second box before the last question.** It says "Nothing is changed before you answer the last question", but it
   installs packages and adds temporary addresses on the second box before "Go ahead?" (`haadd/add.go:469, 516, 549`).
5. **An unknown `--tags` name selects nothing**, silently (`internal/cli/core.go:264`). Also, `time` is a valid tag that the help text omits.
6. **No command names the last step.** Neither the join's verdict nor the apply after it says that `ha peer setup` is next (field history,
   report-115).

## The proposal

### A. One state model

A package (`internal/nodestate`) reads every marker once. For each layer it returns `ok`, `held`, `failed`, `waiting` (for a confirm or the other
node) or `absent` (not configured), with the evidence and the one command that moves it on. It also returns the lifecycle stage, and the other
node's layers over the admin API when that exists (L9), or over the same ssh session `ha peer recover --via` uses.

Every refusal in every command is built from it, so a command that refuses says which layer and which step: "L8 pair: the token was used at
14:02; on the primary: `dmzctl bootstrap --new-token`".

### B. One view: the matrix

`dmzctl state` (read-only, no root needed for the summary) prints the layers bottom to top. It shows one column for this node and, when known, one
for the other. A `next:` line names the lowest layer that is not ok and its command.

    layer            this node (b)                 other node (a)
    L0 os            ok   dmzd 2.1.65              ok   dmzd 2.1.65
    L1 ownership     ok   confirmed 12-08 14:00    ok
    L2 nics          ok   wan0 lan0 ha0            ok
    L3 network       ok                            ok
    L4-5 firewall    ok   inet dmz                 ok
    L6 services      ok   kea dns time             ok
    L7 ha            held sync.key missing          ok   MASTER
    L8 pair          waiting  no token here        ok   token valid to 03:00
    L9 admin link    absent                        absent
    confirm          none waiting                  none waiting
    next: here, `dmzctl bootstrap --join TOKEN` (the token is shown by `dmzctl bootstrap` on a)

`doctor`, `host status`, `bootstrap --status`, `ha peer recover` and the motd become views of the same model. They keep their own extra checks, but
none of them computes the node's state on its own any more. This is option A of Q-CLI-23, widened from the bootstrap steps to every layer.

### C. Holds instead of stops (generalizing R-APPLY-10)

The layers fall into two classes.

- **Foundation, L2 to L5** (NICs, network, hold, main firewall). It stays fail-fast, with the daemon's rollback. A box half-way through its own
  firewall is worse than a refused apply.
- **Services, L6 and L7** (each of dhcp, dns, time, bird, vpn and ha is its own unit). Any failure of a service holds that service and the rest
  of the apply runs: a validation error in its section, a missing or unsafe secret, a unit that does not start, a handler that fails. The report
  says `HELD dhcp: <why>; to finish: <command>`. The held unit keeps its previous files and state, the way HA held does now.

This needs three changes:

- validation reports each error with the layer of the key it concerns;
- the engine records each layer's result (`/var/lib/dmz/apply/layers.json`, read by the state model);
- R-APPLY-28 becomes "a failure stops the foundation; a service failure holds that service".

A NIC that is not named holds only the components that bind it, not the whole apply. The daemon route's whole-apply rollback stays for a
foundation failure. For a held service it is not needed: nothing of that service changed.

### D. One way forward

`dmzctl bootstrap` is already idempotent and "continues where it stopped". Extend it to the whole lifecycle, so the field journey is the same
command run until it reports done:

1. Takeover, confirm, secrets, token (as now).
2. The first apply on this node.
3. `ha pair`. This needs both consoles; it stays a step that says so.
4. `ha peer setup`, from the primary, once the state model sees both nodes applied and pinned.

Each run shows the matrix and the plan, asks once, does every step that needs no other node or human, then stops at the first step that does and
prints exactly that: "now on b: `dmzctl bootstrap --join TOKEN`". The field sequence of 2026-12-09 had about 30 commands. It becomes `bootstrap`
on a, `bootstrap --join` on b, `bootstrap` on a, plus the console steps of `ha pair`.

The admin in a crisis needs two commands: `dmzctl state` to see, `dmzctl bootstrap` (or the one command the state names) to move on. Every
individual command stays, for experts and for repair.

### E. One confirm

`dmzctl confirm` confirms whatever is waiting: the takeover's dead-man timer or the daemon's apply window, in that order. `host confirm` stays as
an alias. The state model shows which confirm is waiting, and until when.

## Order of work

1. Defects 1 to 7 (6 above, 7 under *The seal in the field*). They are small, and testable without a box.
2. A and B: the state model and `dmzctl state`. They are read-only, can be tested with the fake file system, and unblock the rest. They also close
   Q-CLI-23 option A.
3. E: one confirm.
4. C: holds for the service layers. This changes R-APPLY-28 and needs the KVM bed (a V-scenario per held service).
5. D: `bootstrap` across the whole lifecycle. It needs the bed (V15 and V25 already build a pair).

## The seal in the field (2026-12-09)

Owner, 2026-12-09: "ha seal on dmzd-0 blocked us from operations. [...] It was something to do with transfering or building secrets on dmzd-1.
After I removed the seal, the bootstrap completed, and doctor showed that bootstrap was built, but the ha peer setup was incomplete - no tunnel.
[...] After the bootstrap, I had to apply on both machines before I could run the peer setup. Once the peer was setup, the tunnel came up
successfully."

The refusal text was not saved. The code has one path that fits:

1. The primary still pinned the key of the secondary's earlier install (`/var/lib/dmz/ha/peer.json`).
2. The rebuilt secondary has a new pair key. Its `bootstrap` runs `ha pair`, which needs the primary to answer at the same time.
3. On the primary, `ha pair` meets a different key, and replacing a pinned key under the seal is refused (`internal/ctl/ha/pair.go:161-165`, R-HA-53).

The seal did its job: a new key replacing a pinned one is the case it guards. What was missing is a layer view. The refusal does not say "the
other node's key changed: if you rebuilt it, lift the seal here and pair again".

**Defect 7.** The primary's `bootstrap` counts any pin as done: its `linkpair` step is ok when a pin exists (`internal/ctl/bootstrap/bootstrap.go:584-586`),
even a pin of a key the peer no longer has. L8 showed ok while it was broken. The state model must compare the pin with the key the peer advertises
now; `ha peer setup`'s preflight already does this (`hapeer/link.go:325`).

The order is confirmed by the same run: after the join, both nodes need their first apply (daemon running, converged) before `ha peer setup` can
run, and `ha peer setup` is what builds the WireGuard tunnel. Part D puts both steps into `bootstrap`.

## Open items

- The output of the first `--join` that failed, if it recurs.
