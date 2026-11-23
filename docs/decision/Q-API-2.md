---
id: Q-API-2
title: "A web configurator for bootstrap and first configuration: what does it cover, and how is it reached before any config exists?"
status: decided
raised: 2026-11-16
decided: 2026-11-16
decider: owner
blocks: []
spec: [docs/spec/api.md R-API-3, R-API-4, R-API-8, docs/spec/cli.md, docs/install/BOOTSTRAP.md]
related: [Q-API-1, Q-REMOTE-1, Q-CORE-1, Q-CLI-12, Q-CLI-13]
superseded_by:
---

# Q-API-2: A web configurator for bootstrap and first configuration

## Question

The owner asked for "a web configurator for bootstrapping and initial configuration" (2026-11-16), so that an operator can take a base Arch box, or an HA pair, to its first apply in a browser instead of the CLI. Two things are not settled by the spec:

1. **Scope.** Does the configurator run the bootstrap steps (`host check`, `adopt`, `takeover`, the secrets, the pairing token of Q-CLI-13), write and review `gateway.yml`, and drive validate, plan, apply and confirm; or only the configuration part after bootstrap?
2. **Reach and trust.** Before a configuration exists, `dmzd serve` has no token and no listener: the API socket is root-only, the TLS listener is off by default (R-API-3), and the LAN service `api` is rendered only when listed (R-API-8). An unauthenticated setup page on a box that has a WAN side is the riskiest surface dmzd would have. How is it reached, and who may use it?

## Context

- A web UI already exists: `internal/api/ui/` (`/ui/`, one page, R-API-4, R-API-7). It is an operator console for a running node: it needs a token, a configuration on disk and a reachable API. It is not a bootstrap tool.
- `dmzctl bootstrap` (docs/install/BOOTSTRAP.md, Q-CLI-12, Q-CLI-13) is the step-by-step, idempotent, backed-up path for the same job, and it runs on the box's console or over SSH.
- Q-CORE-1 kept the WebUI out of the first-release gate; this is a new request, not a gate item of the current cycle (docs/dev/NEXT-RELEASE.md).

## Options

- **A. Extend the existing UI into a first-run wizard.** One UI, one code path. It needs the API up before any config: either the TLS listener starts by default on first run (a listener on a fresh box), or the operator creates a token on the console first. The second is safe but means the browser cannot be the first step.
- **B. A one-shot setup mode.** `dmzctl bootstrap --web` (or `dmzd setup`) starts an HTTPS listener on the LAN address only, for the length of the bootstrap. It refuses WAN-side addresses, prints a one-time code on the console, and closes itself after the first confirmed apply or after a timeout. The wizard calls the same step functions as `dmzctl bootstrap`, with no second copy of the logic.
- **C. A separate setup page or service, shipped on its own.** More to ship and audit; it talks to the box's API anyway, so it adds a second authority for no gain.
- **D. Later.** The CLI bootstrap stays the only first-run path; the web console comes after the first apply, through the existing UI (R-API-4).

## Recommendation

**B, scoped to the whole bootstrap plus the first configuration** (host check, adopt, takeover, secrets, review of the draft, validate, plan, apply, confirm), built as a front end over the same steps as `dmzctl bootstrap`. Reach: LAN only, the one-time code shown on the console (so a remote stranger on the WAN cannot start it), the listener closed when the job ends. It leaves the decisions about HA pairing (Q-CLI-13) to the same token rule, and changes no rendered output, so no golden moves. Build it after the current release gate, in the next cycle.

## Decision

Owner (2026-11-16), verbatim (pasted notes, "Key stupid plans" as the owner wrote it):

> - dmzd bootstrap web
>   - starts a web-server on port 8444
>   - provides basic outline of details
>   - end-user may have the dmzd skill on their workstation (we'll plan on that being the case)
>   - the web-bootstrap should kick out auth on the CLI, but it should be simple enough for an admin to type it in by hand
>   - we need to provide the end user enough details to create a basic gateway.yml
>   - the web-bootstrap should be run as a regular user, and it should write the proposed gateway.yml out to the local folder
>   - the web-bootstrap should be able to run config validation

What it means:

- **Command and scope.** `dmzd bootstrap web` is a new subcommand. Its job is the first configuration: it outlines the details, helps the operator fill in enough of `gateway.yml` for a basic gateway, and writes the proposed file to the local folder. The host steps (`host check`, `adopt`, `takeover`, the secrets) stay with `dmzctl bootstrap` on the console. The web tool does not apply anything.
- **Port.** 8444 (not the API's 8443 of R-API-8: a different service, so it needs its own rule if it is ever reachable from the LAN).
- **Privilege.** Runs as a regular user, not root.
- **Output.** Writes the proposed `gateway.yml` to the local folder.
- **Validation.** The tool runs config validation on the draft.
- **Auth.** A code printed on the CLI that the admin types into the page by hand. Simple, no account, no token store.
- **Workstation.** The end user may have the dmzd skill on a workstation; we plan on that.

Owner (2026-11-16), verbatim: "We'll plan on this web-bootstrap (webbs) run on the propsed firewall box.  It will be used for standalone, shared-ha, and vip-ha.  Once saved, it should offer to install the gateway.yml, which may require sudo-elevation on the cli"

What the second message means:

- **Where.** `webbs` runs on the proposed firewall box itself, as a regular user. The workstation is not the host of the tool.
- **Topologies.** It covers `standalone`, `shared-ha` and `vip-ha`. The draft asks for the role and the HA parameters of the chosen topology. The HA secrets and the pairing (Q-CLI-13) stay with `dmzctl bootstrap`; `webbs` does not create them.
- **Install.** After the draft is saved and validated, `webbs` offers to install it as `/etc/dmz/gateway.yml`. The install may need sudo. The offer and the password prompt happen on the CLI that started `webbs`; the web page never elevates. An existing `gateway.yml` is never overwritten without an explicit choice, and the replaced file is backed up first (the rule of `dmzctl bootstrap`).

Still not decided: the address the server listens on. The box has no firewall rule for port 8444 before it is configured, so a LAN listener needs a rule that does not exist yet. The recommendation is that `webbs` listens on `127.0.0.1` only, and the admin reaches it with an SSH port forward over the existing `ssh` service. That adds no rule and no network exposure.

## Actions

- [x] Scope and auth decided (2026-11-16): the configuration only, port 8444, regular user, a code typed by hand, writes the draft and validates it.
- [x] Where: on the proposed firewall box, as a regular user (owner, 2026-11-16).
- [x] Built as `dmzd-webbs` (2026-11-16, side-loaded beside 1.37.7, not in core): `internal/webbs`, `cmd/dmzd-webbs`. Listens on `127.0.0.1:8444` only (the recommendation below, as built; the owner has not confirmed it).
- [ ] Owner: confirm the listen address. Recommended: `127.0.0.1:8444` with an SSH port forward (no firewall rule); the alternative is a LAN listener, which needs a rule and a reach decision like Q-API-1.
- [ ] Certificate (owner, 2026-11-16: "Webbs will probably need to create a self-signed certificate for use on the web server"). Recommended: `webbs` reuses the generator of R-API-3 (`internal/api/listen.go`, `EnsureCert`: a self-signed ECDSA P-256 certificate, the key at mode 0600, written beside its path). Its path is in the user's own config directory, since `webbs` runs as a regular user. The CLI prints its SHA-256 fingerprint, and the admin compares it with the browser's warning before typing the code. Owner: confirm, or name another rule.
- [x] Built: the self-signed certificate reuses `api.EnsureCert` (the same code as R-API-3, no change to it).
- [x] Built: the sudo install (`dmzd-webbs install`, root only, validates first, keeps the replaced file in /var/lib/dmz/backup).
- [x] Built (2026-11-16): the standalone, vip-ha and shared-ha shapes, on the schema as it stands (the peer is still an IPv4 address; Q-HA-22 will change that, see WEB R-WEB-5 and R-WEB-6).
- [x] Spec requirements R-WEB-1 to R-WEB-11 in `docs/spec/webbs.md`, with their named tests (the gate passes).
- [x] Basic tests: the handler end to end (code, session, cross-site refusal, draft and save for each shape, refused invalid save, previous-file copy).
- [ ] Not built: the browser-side strip of credentials (R-WEB-10); the sudo prompt is not driven by a test (R-WEB-9).
- [ ] Owner: the sudo install on the CLI, the topologies and the HA handover to `dmzctl bootstrap` follow the Decision above; confirm the listen address before the spec is written.
- [ ] When that is decided: a spec requirement in `docs/spec/cli.md` (or a `setup` area) with named tests, the port in the firewall rules if it is reachable, and the `docs/dev/PLAN.md` entry.
