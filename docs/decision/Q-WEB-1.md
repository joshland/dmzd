---
id: Q-WEB-1
title: "Pair mode for webbs: configure both nodes of a new cluster from one browser session"
status: decided
raised: 2026-11-16
decided: 2026-11-16
decider: owner
blocks: []
spec: [docs/spec/webbs.md R-WEB-2, R-WEB-5, R-WEB-6, R-WEB-14]
related: [Q-API-2, Q-HA-22]
superseded_by:
---

# Q-WEB-1: Pair mode for webbs

## Question

A new cluster may start with both nodes unconfigured, or with neither. `dmzd-webbs` configures one node. Should it be able to find the other node's `webbs`, pair with it, and draft and validate both `gateway.yml` files in one session? How does the pairing prove itself?

## Context

R-WEB-5/6 draft one node at a time; the admin repeats the form on the other box and must keep the shared values (VRRP id, shared addresses, peer addresses) in step by hand. The mockup `docs/mockups/webbs.html` shows the paired view: two columns (fw1 blue, fw2 amber, shared values purple), every interface of both nodes configurable, derived peer fields, cross-checks.

## Options

- **A. Pair mode as the owner described it** (below).
- **B. Keep one node per session.** No new interface; the admin keeps the two forms in step.

## Recommendation

A, with the pairing proof bound to the peer's certificate (the code is never sent as text: a keyed hash of the code and the certificate fingerprint is), so that a machine on the link cannot answer for the peer with its own self-signed certificate.

## Decision

Owner (2026-11-16), verbatim:

- "if they expect to configure both at once, the webbs should look for ipv6ll peering on all interfaces. My thought is that the cli will prompt for neighor webbs passwords for neighbor peering."
- "My simplest thought would be a prompt to search for the peer, and a prompt to allow entering the peer one-time code. It should allow a couple retries (since we already allow 5), and should not crash on failed codes."
- "separate pairing codes are expected, these should be allowable in the ui or in the cli. (e.g. if it is done in the cli, the UI automatically finds the pairing exists)"
- "If the admin has the one-time code for both peers and uses it that should be enough to permit operation"
- "We will be running this and the existing startup already has a prompt about interfaces to listen on, that allows us to select a suitable interface. e.g. maybe only the LAN will be configured"
- Seamless handling of the VRRP secret and sync key is wanted, but "can be left for later".
- "if/when we have peers paired, we should allow configure of all interfaces on both nodes and use color-based highlighting as a visual key. We want to make this quick and easy."

What it means:

1. Discovery is IPv6 link-local, on the interface(s) the admin chose at startup (R-WEB-14), not on every NIC. Nothing secret is announced.
2. The pairing code is its own one-time code, separate from the login code, with its own wrong-attempt budget per peer (3 by default). A wrong code never stops the server; a locked peer is refused for a while.
3. The pairing may be started on the console or in the page; the page finds a pairing made on the console.
4. The pairing proof is bound to the peer's certificate (see Recommendation).
5. Holding both codes is the consent: the peer's console asks no further question before its draft is written.
6. The page shows both nodes at once, colour-coded; shared values are entered once; peer addresses are derived; both drafts go through the core validator, plus cross-checks (distinct hostnames and addresses, HA addresses in one network, opposite roles, equal shared values).
7. The secrets stay with `dmzctl bootstrap` for now.

## Actions

- [ ] Spec: new requirements R-WEB-17.. (discovery, pairing code, certificate-bound proof, paired draft) and a contract `docs/contracts/webbs-pairing.md`.
- [ ] Build the pairing, then the page of `docs/mockups/webbs.html` (script moves to `/assets/`: CSP `script-src 'self'`).
- [ ] Later: the secrets over the pairing channel.
