---
id: Q-SCOPE-2
title: "Formula bugs found during the spec work: fix in the formula, or only in the port?"
status: superseded
raised: 2026-10-26
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/dev/OPEN-QUESTIONS.md (formula defects)]
related: [Q-PAR-1]
superseded_by: owner 2026-11-09 (commit 2dd9dcf6)
---

# Q-SCOPE-2: Formula bugs found during the spec work: fix in the formula, or only in the port?

> **Superseded** (decision audit 2026-12-05) by owner 2026-11-09 (commit 2dd9dcf6): the formula is deprecated (owner, 2026-11-09, commit 2dd9dcf6) and is no longer changed; dmzd fixes its own behaviour through its spec. The record is kept as history; its open actions are void.

## Question

The spec writers found about 40 formula defects. Are they fixed in the formula before the port, or only in dmzd?

## Recommendation

Fix them in the formula, with a test, so the reference is correct and the port has nothing to special-case.

## Decision

Owner (2026-10-27), verbatim: "fix in the formula for consistency"

Fixed in the formula, each with a test and, where output changes, a golden or error-golden change; each fix is listed as a deviation (Q-PAR-1).

## Actions

- [x] (void: superseded) `dmzctl dhcp reserve` and `addr` crash with a `lan:` list (dmz/ctl/dhcp.py:243)
- [x] (void: superseded) `conn kill --port` matches dport only
- [x] (void: superseded) `dns flush` does no pool-cache expunge
- [x] (void: superseded) `monitor on|off --persist --dry-run` writes the runtime sysctls
- [x] (void: superseded) `dmzctl setup --validate F` exits 2 (needs `--`)
- [x] (void: superseded) `fw show --all` lists the nonexistent table `ip dmz_nat`
- [x] (void: superseded) `vpn request approve --psk` writes the `.psk` file before the edit; `client rm`/`site rm` never delete it
- [x] (void: superseded) `vpn policy show` omits inbound ports
- [x] (void: superseded) `vpn policy set --position N` with several rules inserts them reversed
- [x] (void: superseded) `conn top` does not check its IPs
- [x] (void: superseded) `dmz-client import` prints Python's errno text
- [x] (void: superseded) the DNS override and lease files ignore `DMZ_ROOT`
- [x] (void: superseded) the `HANDLERS` text disagrees with the role's handler commands
- [x] (void: superseded) the HE update URL breaks when it already has a query
- [x] (void: superseded) a tunnel-level `egress_ip` serving no peer is accepted silently
- [x] (void: superseded) stale comments (sysctl.py freebind)
