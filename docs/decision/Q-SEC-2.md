---
id: Q-SEC-2
title: "Is the apply scope meant to be less than root?"
status: decided
raised: 2026-11-09
decided: 2026-11-10
decider: owner
blocks: [S-2 (docs/dev/REMEDIATION_PLAN.md)]
spec: [security.md, config.md, validation.md]
related: [Q-REMOTE-1, Q-HA-13, Q-SEC-1]
superseded_by:
---

# Q-SEC-2: Is the apply scope meant to be less than root?

## Question

An `apply`-scope caller (a Terraform token, an MCP session with `allow_apply`, an ssh key with scope `apply`) can make dmzd read any root-owned
one-line secret and send it off the box. Is `apply` meant to be weaker than root, so that this is a defect to close, or is apply equal to root by design?
The answer sets how far the fix goes (review item S-2, docs/old-docs/review/RECOMMENDATIONS-2026-11-09.md).

## Context

- `admin.peer.api_token_file` is checked only for being an absolute path (`internal/validate/admin.go:125`). `internal/api/sync.go:116` reads that file and sends
  its content as `Authorization: Bearer` to the configured peer URL. The URL, the peer's overlay key and endpoint, and the cert pin all come from the config.
- So a config that points the peer at the attacker and sets `api_token_file: /etc/dmz/wg/<t>/private.key`, the `ha.sync_key_file` or `/var/lib/dmz/ha/pair.key`
  leaks that secret on the next `GET /v1/sync/status`, which needs only read scope. The tunnel broker `url` + `password_file` pair has the same shape.
- `GET /v1/keys/tunnels` returns plaintext WireGuard private keys to any apply token on an unpaired v4 pair (`internal/api/tunnelkeys.go:96-106`), and the call
  is not audited (`internal/api/audit.go:42`).
- R-SEC-30 says secrets never leave their files; Q-HA-13 promises that "a stolen token reads nothing".
- An apply caller can already open ports and add VPN peers, so it can reach the box in other ways. The difference here is that the secrets themselves leave the
  box, silently, and keep working after the config is reverted.

## Options

- A. **Apply is less than root.** Add an `admin` scope (API token, ssh key, MCP flag). Changes to `admin.peer`, the overlay peer keys and endpoints, the
  broker URL and any `*_file` key need `admin`; an apply-scope plan that touches them is refused, with the keys named. Key export gets a peer-only scope and is
  audited. Every `*_file` key is also confined as in B. Cost: a new scope through the API, remote, MCP and Terraform; error goldens.
- B. **Apply equals root, documented.** Only the file paths are confined: each `*_file` key must live in its own per-kind directory (`/etc/dmz/peer/`,
  `/etc/dmz/ha/`, `/etc/dmz/he/`), and a path that is another known secret is refused. Key export is audited. Cost: small; error goldens.
- C. Keep it as it is and document the risk.

## Recommendation

A. The scopes exist so that automation (Terraform, an AI through MCP) can be given less than root. If `apply` can take the keys, the scope split guards
nothing that matters. The confinement in B is part of A in any case.

## Decision

Owner (2026-11-10), verbatim: "q-sec-2: option A"

The `apply` scope is less than root.
- A new `admin` scope sits above `apply`, in every client that carries a scope: API tokens, ssh forced-command keys (Q-REMOTE-1), the MCP server's flags and the Terraform provider.
- A plan whose diff touches any of the following needs `admin`: `admin.peer`, the overlay peer keys and endpoints, the tunnel broker `url`, or any `*_file` key. An `apply`-scope apply of such a plan is refused, naming the keys.
- Every `*_file` key is confined to its own per-kind directory, and a path that is another known secret is refused (option B's confinement, as part of A).
- Key export (`keys/tunnels`, `keys/sync`) moves to a peer-only scope and is audited.

The decision is done once the spec change in security.md (and the R-SEC-34 scope table) is made; work item S-2 in docs/dev/REMEDIATION_PLAN.md.

## Actions

- [x] The owner picks A, B or C (A, 2026-11-10).
- [x] Spec: R-SEC-39 (the admin scope, protected keys) and R-SEC-40 (peer scope for key export) in security.md; R-SEC-34 names the four scopes. R-SEC-41 (path confinement) waits for Q-SEC-3.
- [ ] Error goldens for a refused path; the DEVIATIONS row if any golden changes.
- [x] `keys/tunnels` and `keys/sync` audited (R-SEC-37, S-11) and behind the peer scope (R-SEC-40).
