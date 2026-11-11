# Practical advice: what to do with the differences

Follows from [DIFFERENCE-REPORT.md](DIFFERENCE-REPORT.md). It is advice, not a plan: nothing here is decided, and anything that changes behaviour needs a decision record and a spec change first (CLAUDE.md, "No behaviour without a requirement").
It rests on a reading of the spec text, not of the code. Check an item against the code before acting on it.

Sizes: **S** is a day or two, **M** about a week, **L** several weeks.

## 1. The judgement in one paragraph

Do not replace the project's design with the fresh one. The project's depth (the shared-WAN pivot, the networkd teardown rules, the input hardening, the enrolment flow) is worth more than the fresh spec's tidiness, and a rewrite toward a general model would lose it.
What the fresh spec shows is **where the project is narrow**. The firewall cannot express an ordinary rule, there is one WAN, and HA allows one LAN zone. It also shows where the project is **hard to automate against**: text contracts, no error codes, one snapshot, no drift check.
Before either, the spec has to be **true**, because several files contradict each other and still describe the formula.

## 2. First: make the spec true (S to M, no behaviour change)

These cost little and every later step depends on them. None needs a decision.

1. **Resolve the contradictions** listed in section 6.1 of the difference report. The ones that can mislead an implementer today:
   - apply.md: R-APPLY-28 and section 12.14 against R-APPLY-52/53; the "not built" headings over built requirements.
   - Replay handling on the guard channel: R-SW-42 against shared-wan 11.11, 11.13 and ha-guard §4/§5.
   - Tunnel key copy: R-VPN-14 against R-SEC-33, R-SEC-40, R-HA-21.
   - R-SW-35 status in three places.
   - `rule_counters` default (R-VAL-234 against R-CFG-24).
2. **Bring config.md and validation.md to schema 2.** Q-CFG-5 makes schema 2 the standard, but R-CFG-1 says there is no version key and R-VAL-6 lists no schema-2 keys. Until this is done the two largest spec files describe the legacy input.
3. **Remove the formula from the contract.** Requirements that describe a play, `dmz_*` switches, argparse or Python `repr` should either be restated as dmzd behaviour or deleted. Evidence that names a Python test or `bin/dmzctl` is not evidence; replace it with a Go test name or mark the requirement honestly.
4. **Extend the gate** so this cannot return (S):
   - fail when evidence names a file path that does not exist;
   - fail when a `built` requirement's own text contains "not built", "pending", "no test" or "never run" (it should be `built, gap`);
   - list ids that not-built.md and a spec file disagree on.
5. **Split the catch-all ids**: R-V6-1 and R-ALERT-7 each hold many features and cannot be tested or marked as one.
6. **Decide what to do with defects kept as contract** (R-VAL-10, R-VAL-367, the `ha.enabled: "no"` case, silent duplicate keys). Each is either a bug report or a decision record. `golden_errors` is the owner's, so this needs the owner.

## 3. Cheap wins from the fresh spec (each S or M)

Ordered by value for an operator who automates. Each needs a spec requirement and, where marked, a decision.

| # | What | Why | Size | Note |
|---|---|---|---|---|
| 1 | **Role history with cause** (FS-HA-32) | ha-state §4 has "no history and no timestamp". After a failover the first question is "why". | S | A small append-only file per node; shown by `dmzctl ha status`. |
| 2 | **Failover readiness for both HA modes** (FS-HA-29) | R-SW-31 is planned and only for the shared WAN. A static-VIP pair has the same question. | M | Start with what is already known: peer seen, sections equal, conntrackd state, Kea HA state. |
| 3 | **Replication lag** (FS-HA-20) | Today only `syncing`. Lag is the number that says whether a failover would keep flows. | S | conntrackd statistics as a metric and in readiness. |
| 4 | **Expiry on runtime switches** (FS-APPLY-14) | `monitor on`, `ha maintenance` and live `dns override` have no expiry (R-CLI-20, R-CLI-22, R-CLI-26). A forgotten maintenance flag is a pair with no standby. | S | At least an alert after a time; better a mandatory `--for`. Decision needed for the default. |
| 5 | **Impact class in the plan** (FS-APPLY-1) | R-APPLY-50 already writes effects in words. A fixed class (`none`, `control-plane`, `flows`, `role`) lets automation gate on it. | S | The handler table (R-APPLY-29) already knows which actions restart what. |
| 6 | **A machine-readable "changes pending"** (FS-APPLY-2) | CI cannot ask "is this node converged". | S | Exit 2 is taken (usage, R-CLI-3), so use a flag (`plan --exit-code`) or a JSON field. Decision needed. |
| 7 | **`--output json` on status-type commands** (FS-API-2) | R-CLI-5 makes text the contract; about 80 subcommands have fixed column widths and no golden. JSON is cheaper to keep stable than columns. | M | Start with `status`, `ha status`, `plan`, `validate`. Then relax the column-width requirements. |
| 8 | **Error codes beside the text** (FS-VAL-2) | Tools match on exact strings today. | M | Add a code per R-VAL row without changing the text, so `golden_errors` stays byte-equal; JSON output carries both. Owner's files; decision needed. |
| 9 | **Local drift check** (FS-APPLY-13) | Only the peer difference is checked (R-ALERT-5). Hand edits on a node go unseen. | M | `report` only: compare the rendered files and the `inet dmz` ruleset with the last apply; one alert id. |
| 10 | **Warn on unauthenticated sync** (FS-SEC-7) | VRRP password in clear (R-HA-8), conntrackd without authentication (R-HA-12), Kea HA over plain HTTP (R-DHCP-7). Acceptable on a dedicated cable, not on a switched VLAN. | S | A validation warning when the HA link is not a dedicated device; the threat model already has the place for it. |
| 11 | **Bogons on WAN ingress** (FS-FW-10) | The `bogons` set has six IPv4 prefixes and is used only for a VPN match (R-FW-10, R-FW-31). | S | Golden change; follows the golden rules. |
| 12 | **A recovery command** | R-APPLY-55 has the operator delete two files and restart. | S | `dmzctl apply --reset-state` with an audit line. |

## 4. The decisions that matter (raise as decision records)

These change the shape of the product. Each is the owner's.

### 4.1 Finish the single apply engine before anything else (M)

R-APPLY-49's gap leaves an in-process engine without rollback (R-APPLY-28) and editing commands that write directly (R-CLI-6). Every feature added now has to work in both.
Advice: make the daemon path the only one, turn the editing commands into document edits that go through plan and apply, and delete the in-process engine. This also removes one of the contradictions in apply.md.

### 4.2 A general rule between zones (L): the largest gap for an OPNsense replacement

Today a user cannot write "guest may reach 10.0.0.40 on tcp/631" (R-FW-24 is allow or deny per LAN pair; `wan_to_local` accepts only `icmp` and `ssh`, R-FW-18). Almost every OPNsense rule set contains such rules, and the migrator (R-MIG-*) must report them all as unmapped.

Advice:
- Add an ordered `rules:` list to a zone pair, with source, destination, service and action, and user-defined address and service sets. Keep the existing generated chains as the baseline around it.
- Reuse what exists. The VPN policy model (R-VPN-15 to R-VPN-22) is already a rule language with `pol_*` and `inb_*` chains and an `explain`. One rule language for both is less to maintain than two; R-VPN-26 already shows the cost of `explain` and ruleset drifting apart.
- Give rules a stable id and put it in the log prefix (FS-FW-5). It makes `drop_log` (R-FW-34) useful.
- When the rule language exists, a general `fw explain` and policy tests in the document (FS-VAL-7, FS-FW-19) come almost free, and they are the feature neither OPNsense nor pfSense has.
- This is a schema change: do it as schema 3 or as an additive schema-2 key, and say which in the decision.

### 4.3 HA with more than one LAN zone (M to L)

R-HA-19 is not built and R-VAL-393 refuses it. A firewall with a guest network or a DMZ cannot be a pair today. This is a smaller change than 4.2 and blocks more deployments. `ha.vip.lan` becomes a VIP per zone; Kea HA (R-DHCP-7) and radvd (R-V6-11) follow.

### 4.4 Preemption default (S, but a behaviour change)

Static-VIP `preempt` defaults to true (R-HA-1); the shared WAN never preempts. A recovered primary that takes the role back causes a second interruption for no gain, and R-HA-5 says no golden or rig run covers `preempt: false`.
Advice: make false the default in schema 2, test it on the rig, and fix the open point that `dmzctl ha failover` is not specified under `nopreempt` (R-HA-6 against R-HA-22).

### 4.5 The lease: simplify before building (M to L)

The fresh spec arrives at the same conclusion as Q-CORE-6: a single-address WAN needs a lease. Before R-SW-23 to R-SW-33 are built:

- **Timing.** `L` = 1 s and `R` = 200 ms (R-SW-24) under a 1 s guard tick and a 3 s path timeout will expire in normal operation. Choose `L` as a multiple of the slowest tick, and state the bound as an inequality in the spec.
- **Clocks.** The guard uses wall-clock time with a 10 s window (R-SW-25). A lease should be measured in monotonic durations on each node, with a margin for rate error, so that an NTP step cannot make two holders.
- **R-SW-28** ("a LAN host heard within the last `L`") fences a healthy node on a quiet LAN. Use a longer window or drop the condition.
- **One liveness mechanism.** After the lease there would be four (VRRP, guard `/state` and pings, link-local heartbeat, lease). Decide which one is the authority for the role and make the others inputs to it.
- **Names.** Rename the ping witness (R-SW-7) so that "witness" means only the granting one (R-SW-29). A third host's ICMP reply does not prove the peer is dead.
- **Dual release.** With both paths cut and no witness, both nodes release (shared-wan 11.4). Say in the spec that this is the chosen behaviour (`prefer-safety` in the fresh spec's terms) and alert on it.

### 4.6 One document for the pair, without a redesign (M)

The fresh spec's single cluster document is cleaner, but changing the file model is not worth it. The same benefit is available in smaller steps:

- Put a digest of the sections that must be equal into an existing peer call and show it in readiness (item 2 of section 3). R-HA-18 already compares in doctor.
- Offer `dmzctl ha derive-peer`: produce node B's file from node A's plus the few per-node values, so that the second file is generated and not maintained.
- Validate the pair when both files are at hand (`dmzctl validate --peer b.yml`): `ha.wan.mac`, `vrid`, `takeback` and the sync key file must match by hand today (shared-wan 11.13 item 10).

### 4.7 Multi-WAN (L, later)

Not built, and the model has exactly one `wan` mapping. It can wait, but two cheap parts should not:
- a gateway health probe as a metric and an alert, which the static-VIP health check already half has (R-HA-5);
- a decision on whether `wan:` becomes a list in the next schema, so that 4.2 does not have to be redone.

### 4.8 Lifecycle and distribution (M each)

The spec has no requirement for backup, restore, upgrade or teardown, and apply installs packages with pacman (R-APPLY-3, R-APPLY-43).
- Write the restore procedure as a requirement with a rig test: bare host to forwarding, with a measured time (FS-LIFE-4). For an HA product this is the other half of availability.
- State the rolling-upgrade rule for the pair channels (FS-HA-28). R-SW-42 has "no version-1 fallback", which means a pair cannot be upgraded one node at a time across that change.
- Decide whether a second distribution is a goal. If it is, package installation should leave the apply path first.

### 4.9 Generations (M)

One snapshot (R-APPLY-52, R-APPLY-55) gives one step back. Keeping the last N applied documents with their plan and author is cheap, gives `rollback <n>` and makes the audit trail (R-SEC-37) refer to something. The current snapshot restore can stay as the mechanism for the confirm timer.

## 5. What not to take from the fresh spec

| Fresh idea | Advice | Reason |
|---|---|---|
| Direct netlink (section 20, item 5) | Keep networkd | The teardown and reload rules are learned and tested (R-APPLY-15 to R-APPLY-19). |
| HA agent in the daemon, replacing keepalived (FS-HA-2) | Not now | Too large, and keepalived is proven on the rig. Revisit when the lease is built and one authority for the role is chosen (4.5). |
| `vpn peer add` prints a client key (FS-VPN-2) | Keep enrolment | Client-generated keys are stronger (R-ENR-*). A QR code for the response blob would be a fair addition. |
| Tunnels as plain zone members (FS-VPN-5) | Keep namespaces | Isolation and the both-sides-consent rule (R-VPN-20). Unify the rule language, not the mechanism (4.2). |
| Per-zone DNS listeners (FS-SVC-4) | Keep the wildcard bind | R-DNS-3. |
| Includes and `for_each` (FS-CFG-1, FS-CFG-9) | Leave out | R-CFG-48 refuses anchors on purpose; composition belongs in the tool that generates the file. |
| The facts framework as a whole (FS-FACT-*) | Take the rules, not the framework | Adopt two rules where dynamic inputs already exist (WAN lease, lease names, later prefix delegation and feeds): a failed collector keeps the last good value, and every dynamic input has a bound. R-DNSN-4 already does the first. |
| Opt-in confirm (FS-APPLY-9) | Keep "always armed" | R-APPLY-49 is the safer default. |
| Unused configuration as a warning (FS-CFG-5) | Keep errors | Errors keep documents clean; consistent with unknown keys. |
| A single resolver (FS-SVC-4) | Do not change for its own sake | The dnsdist and Knot split is built and tested. Do retire the schema-1 pull path (R-DNS-23) when schema 1 goes, and correct R-DNS-22. |

## 6. A suggested order

1. Section 2: make the spec true, extend the gate. No behaviour change, so no golden change.
2. 4.1: one apply engine.
3. Section 3, items 1 to 6 and 12: the small operator and automation wins.
4. 4.4 and 4.3: the preemption default, then HA with several LAN zones.
5. 4.5: lease design fixes on paper, then build R-SW-23 to R-SW-33.
6. 4.2: the general rule language, with sets, rule ids, `fw explain` and policy tests.
7. Section 3, items 7 to 11; 4.6; 4.9.
8. 4.8, then 4.7.

Steps 2 to 4 are patch or small minor bumps under the versioning rule; step 6 is a minor bump with a schema decision.

## 7. If the fresh spec is kept as a reference

It should be corrected with what the project knows, or it will mislead the next reader:

- Add the kernel and daemon facts from section 3 of the difference report as requirements (netdev teardown, explicit sysctls, Kea's raw socket, keepalived reload on apply).
- Replace FS-VPN-2 with client-generated keys and FS-SVC-4's listener rule with a wildcard bind and access control.
- Expand FS-HA-9 to FS-HA-11 with silence toward the upstream, the pivot order and takeback.
- Make FS-HA-15 a bounded wait.
- Mark the targets in section 12.7 as unmeasured.
