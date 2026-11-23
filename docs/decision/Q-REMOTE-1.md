---
id: Q-REMOTE-1
title: "Running dmzctl remotely: transport and authentication"
status: decided
raised: 2026-11-05
decided: 2026-11-05
decider: owner
blocks: [Q-PKG-4]
spec: []
related: [Q-AI-1, Q-CLI-13, Q-APPLY-2, Q-SEC-1]
superseded_by:
---

# Q-REMOTE-1: Running dmzctl remotely: transport and authentication

## Question

An operator wants to run `dmzctl` (and the `dmz-mcp` server, the Terraform provider and the WebUI) from a workstation against one or more firewalls. How does the client reach dmzd, who is it, and what may it do?

## Context

Today `dmzctl` runs on the box as root and reads the live system (`ha`, `conn`, `fw`, `dhcp`, `status`). dmzd's API (`/v1/validate|plan|apply|confirm|rollback|status|config`) listens on a root-only unix socket (no token) and, optionally, on a TLS network listener with bearer tokens in four scopes (`read < plan < apply < admin`; only hashes are stored, shown once; the certificate is self-signed and pinned by SHA-256). The API covers config work, not the diagnostics. `bootstrap` already uses SSH with the host key pinned to a fingerprint (Q-CLI-13). The AI path (Q-AI-1) wants a token the model never sees.

## Options

- **A: SSH, run dmzctl on the box.** `dmzctl --host fw ...` runs `ssh fw dmzctl ...`. Auth: SSH keys, agent, hardware keys, certificates; host key pinned. No new secrets or listener. Cost: shell access is broad (root or sudo for everything), no per-operator scope, output parsing only through text/JSON flags.
- **B: the HTTPS API with tokens.** `dmzctl --remote https://fw:8443 --token-file F`. Auth: scoped bearer token, pinned certificate. Cost: a network listener on the firewall; the API lacks the diagnostics (needs new `read` endpoints); tokens are long-lived secrets on workstations.
- **C: SSH carrying the API (a proxy command).** `ssh fw dmzd proxy` connects the SSH stream to the root-only unix socket; `authorized_keys` binds each key to a scope and a name: `command="dmzd proxy --scope plan --name alice",restrict ssh-ed25519 ...`. Auth: SSH. Authorization: the scope in `authorized_keys`, enforced by dmzd, recorded in its audit log with the key's name. No listener, no tokens, no sudo, revocation = remove the key. The client speaks the API over the stream. Cost: new code (`dmzd proxy`, a client transport); diagnostics need API endpoints (or an allowlisted `dmzctl` read command run by the proxy).
- **D: mutual TLS with per-operator client certificates** (a small CA in dmzd, `dmzctl enrol`). Auth: client certificate, scopes and expiry in the certificate, revocable. Cost: a CA to run and protect, a network listener; most work.

## Recommendation

C, in two steps, with B kept as it is for the WebUI and Terraform (a network listener the admin opts into):
1. `dmzd proxy --scope S --name N` (stdio to the unix socket, scope-checked per request, audit entry with the name) and `dmzctl --host [user@]fw` using it for validate, plan, apply, confirm, rollback, status and config. `apply` keeps the rollback timer; the scope `apply` is given to a key deliberately.
2. Diagnostics (`ha`, `conn`, `fw`, `dhcp`, `status` detail) as `read`-scope API endpoints, so the same path covers them; until then `--host` may run an allowlisted read-only `dmzctl` on the box through the proxy.
Host keys are pinned (known_hosts, strict). The AI server (`dmz-mcp`) uses the same transport with a `plan` key, so the model holds no token at all, only the name of an SSH host the user configured; the private key stays in the user's agent or hardware token.

## Decision

Owner (2026-11-05), verbatim: "I think option c. The admin can still ssh into the server and run dmzctl from there, but this will probably work more smoothly."

Option C: SSH carries the API through `dmzd proxy`, with the scope and name bound to each authorized key. The HTTPS listener stays opt-in for the WebUI and Terraform; an admin may still ssh in and run dmzctl on the box.

## Actions

- [x] `dmzd proxy`, the client transport in `internal/remote`, `dmzctl --host`, `dmz-mcp` over it; audit shows the key name (`ssh:<name>`). Not tried against a real sshd yet.
- [x] A `read`-scope API for the diagnostics: `GET /v1/status` and `/v1/doctor` already exist at `read`; `ha`, `conn`, `fw`, `dhcp` detail stay local-only for now.
- [x] docs/admin/REMOTE.md: `authorized_keys` examples per scope, key rotation, how to give an operator `plan` only.
