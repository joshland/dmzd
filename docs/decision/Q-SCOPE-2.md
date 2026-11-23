---
id: Q-SCOPE-2
title: "Formula bugs found during the spec work: fix in the formula, or only in the port?"
status: decided
raised: 2026-10-26
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/dev/OPEN-QUESTIONS.md (formula defects)]
related: [Q-PAR-1]
superseded_by:
---

# Q-SCOPE-2: Formula bugs found during the spec work: fix in the formula, or only in the port?

## Question

The spec writers found about 40 formula defects. Are they fixed in the formula before the port, or only in dmzd?

## Recommendation

Fix them in the formula, with a test, so the reference is correct and the port has nothing to special-case.

## Decision

Owner (2026-10-27), verbatim: "fix in the formula for consistency"

Fixed in the formula, each with a test and, where output changes, a golden or error-golden change; each fix is listed as a deviation (Q-PAR-1).

## Actions

- [ ] `dmzctl dhcp reserve` and `addr` crash with a `lan:` list (dmz/ctl/dhcp.py:243)
- [ ] `conn kill --port` matches dport only
- [ ] `dns flush` does no pool-cache expunge
- [ ] `monitor on|off --persist --dry-run` writes the runtime sysctls
- [ ] `dmzctl setup --validate F` exits 2 (needs `--`)
- [ ] `fw show --all` lists the nonexistent table `ip dmz_nat`
- [ ] `vpn request approve --psk` writes the `.psk` file before the edit; `client rm`/`site rm` never delete it
- [ ] `vpn policy show` omits inbound ports
- [ ] `vpn policy set --position N` with several rules inserts them reversed
- [ ] `conn top` does not check its IPs
- [ ] `dmz-client import` prints Python's errno text
- [ ] the DNS override and lease files ignore `DMZ_ROOT`
- [ ] the `HANDLERS` text disagrees with the role's handler commands
- [ ] the HE update URL breaks when it already has a query
- [ ] a tunnel-level `egress_ip` serving no peer is accepted silently
- [ ] stale comments (sysctl.py freebind)
