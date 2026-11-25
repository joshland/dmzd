---
id: Q-API-3
title: "How the API's network listener is turned on: a gateway.yml key or a dmzctl command"
status: decided
raised: 2026-11-24
decided: 2026-11-25
decider: owner
blocks: []
spec: [docs/spec/api.md]
related: [Q-API-1]
superseded_by:
---

# Q-API-3: How the API's network listener is turned on: a gateway.yml key or a dmzctl command

## Question

The network listener (tcp 8443: Prometheus, the WebUI, Terraform) starts only with `dmzd serve --listen ADDR`, which an operator adds with
`systemctl edit dmzd`. Setting up Prometheus on the first field unit, `/etc/dmz/api.crt` did not exist because nothing had started the listener, and
`dmzctl test` failed `api.lan` with `api` in `lan_to_local` and no listener. The request was frozen in NEXT-RELEASE.md (2026-11-24) as "needs a decision".

## Options

- A. A `gateway.yml` key, `api.listen: ADDRESS:PORT` (schema 2). dmzd opens, moves or closes the listener itself when the applied document changes,
  so it goes through apply, confirm and rollback, shows in `--check`, and is in backups; the firewall admits the port on the LAN with that address.
- B. A `dmzctl api listen ADDR` / `dmzctl api off` command that writes the unit's drop-in and restarts dmzd. No schema change, but the setting lives
  outside gateway.yml: not part of apply, rollback, the diff or backups.

## Recommendation

A: it is the one way every other setting of the box is changed, and it needs no restart of the daemon that runs the apply.

## Decision

Owner (2026-11-24), verbatim: "dmzd should be able to rewrite the systemd unit to enable the listener, or it should accept a parameter file that it edits"

Owner (2026-11-25), verbatim: "ok, I missed that you put it in next.  We should make this part of 1.40." Then, asked which way: "Key in gateway.yml
(Recommended)" (option A, as described above, including that the firewall admits the port by itself).

What it means: a freeze exception for 1.40. New requirement R-API-14: `api.listen` (schema 2) is one of a LAN's own static addresses in the document;
dmzd serve without `--listen` follows it (checked every 5 s, so an apply, a confirm and a rollback take effect without a restart, and an address
not up yet at boot is bound as soon as it is); the firewall admits tcp to that address and port on that LAN only. `--listen` still wins when given.
`api` is not a shared HA section: each node names its own address.

## Actions

- [x] Spec R-API-14 and R-API-3 amended; validator, model, firewall rule, listener in dmzd serve, `dmzctl test` api.lan, schema 2 fragment; 1.40.102.
- [x] The bring-up freeze note lists the exception (CLAUDE.md, AGENTS.md).
