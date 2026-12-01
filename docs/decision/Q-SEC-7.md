---
id: Q-SEC-7
title: "ACME over HTTP-01: how the port 80 opening works, which names and services, and how a pair orders"
status: decided
raised: 2026-11-30
decided: 2026-11-30
decider: owner
blocks: [R-ACME-5, R-ACME-8, R-ACME-9, R-ACME-10]
spec: [docs/spec/acme.md, docs/spec/api.md (R-API-20), docs/spec/webbs.md]
related: [Q-SEC-5, Q-SEC-6, Q-DNS-11, Q-HA-38]
superseded_by:
---

# Q-SEC-7: ACME over HTTP-01: how the port 80 opening works, which names and services, and how a pair orders

Decision: A runtime nft set opens port 80 for HTTP-01, an explicit `acme.names`, each node orders its own name, clients use public-chain mode.

## Question

Q-SEC-5 decided HTTP-01 for NEXT but left four points to the spec. The client, the responder, the storage and the renewal timing are built and tested (R-ACME-1 to R-ACME-7, `internal/acme`, against a fake ACME server); wiring them needs these answers.

## Context

- The firewall renders tcp 80 closed on the WAN. A challenge is fetched by the CA from the internet to the name's address, so the box must admit tcp 80 for the length of an order (a few seconds, up to 2 minutes with the poll limit).
- A name needs a public address that reaches the box: Q-DNS-11 gives a DHCP WAN a name; behind CGNAT HTTP-01 cannot work.
- A pair has one WAN address in a VIP pair (the active node) and one per node with a shared WAN port. R-SEC-47: certificate keys are per node.
- The pinning clients (`dmzctl --host`, Terraform `cert_sha256`, dmz-mcp) pin the self-signed certificate or trust the pair CA (R-API-22).

## Options

**1. How tcp 80 is admitted while an order is pending**
- **A. A runtime nft element, no apply** (recommended): the rendered ruleset carries an empty set `acme_open` (an address set or a flag set) and one rule `tcp dport 80 ip daddr @acme_open accept` before the WAN drop; dmzd adds the WAN address to the set for the order and deletes it after, with a timeout equal to the order limit so a crash cannot leave it open. Same mechanism as the runtime switches with expiry (R-CLI-38). Cost: one rule in every golden when ACME is configured (none when it is not).
- **B. A planned apply** that renders the rule, applies it, and applies again without. Cost: two applies per order, the rollback timer in the way, and every order on a pair syncs the document.
- **C. The admin opens tcp 80 by a port forward or `local_ports` rule** and dmzd only binds. Cost: port 80 open all the time (R-ACME-4 says never left open).

**2. Names and services**
- **A. `acme:` in the document**: `acme.names` (list of public DNS names of the box), `acme.email` (optional), `acme.staging` (bool, default false), `acme.services` (`api`, `webbs`; default both). The names are explicit; none is derived from the WAN's DDNS name (recommended: the admin sees what is asked of the CA).
- **B. The DDNS name of Q-DNS-11 is used automatically.** Less to write; a surprise order when DDNS is configured, and the pair names are unclear.

**3. The pair**
- **A. Each node orders for its own name** (`acme.names` per node under the Q-HA-38 `nodes:` section); a VIP pair has the VIP's name ordered by the active node only, and the standby copies nothing (the key is per node). Recommended.
- **B. The active node orders one certificate and ships it sealed to the peer** (a common key; against R-SEC-47).
- **C. No ACME on a pair in NEXT; the pair CA of Q-SEC-6 stays.**

**4. The pinning clients**
- **A. Public-chain mode**: with `--host <name>` and no pin, the client verifies against the system roots for that name; Terraform `cert_sha256` empty and `ca_file` empty does the same (recommended). The pin and `ca_file` keep working.
- **B. A new `--public` flag** (explicit); a client with neither a pin nor a CA file keeps failing as today.

## Recommendation

1A, 2A, 3A, 4A, in this order of work: the responder mount and the nft set (R-ACME-5), the keys and the hourly check (R-ACME-8), the pair names (R-ACME-9), the clients (R-ACME-10).

## Decision

Owner (2026-11-30), verbatim: "q-ai-2: option a; q-cfg-9: option a and you have approval to change the golden schema; q-log-4: option c; q-link-1: if systemd support lldp, let's use it; q-sec-7: accept the defaults you outlined.; q-rtg-5: gate owns the content"

For this record: "q-sec-7: accept the defaults you outlined." The defaults are the recommendations of this record: the port 80 opening is a runtime nft set with a timeout and one rule, never an apply (R-ACME-5); the names are an explicit `acme.names` (with `acme.email`, `acme.staging`, `acme.services`); on a pair each node orders for its own name and key, the VIP name ordered by the active node only (R-ACME-9); clients use a public-chain mode when no pin is set (R-ACME-10).

## Actions

- [ ] Owner answers the four points.
- [ ] Wire `internal/acme` into `dmzd serve` (keys, check at start, on a document change and hourly, the order with the responder open only for its length), the renderer's `acme_open` set and rule, the alert id for a failed renewal in the alert catalogue, `dmzctl acme status`.
