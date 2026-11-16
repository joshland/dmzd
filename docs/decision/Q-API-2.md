---
id: Q-API-2
title: "A web configurator for bootstrap and first configuration: what does it cover, and how is it reached before any config exists?"
status: open
raised: 2026-11-16
decided:
decider: owner
blocks: []
spec: [docs/spec/api.md R-API-3, R-API-4, R-API-8, docs/spec/cli.md, docs/BOOTSTRAP.md]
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
- `dmzctl bootstrap` (docs/BOOTSTRAP.md, Q-CLI-12, Q-CLI-13) is the step-by-step, idempotent, backed-up path for the same job, and it runs on the box's console or over SSH.
- Q-CORE-1 kept the WebUI out of the first-release gate; this is a new request, not a gate item of the current cycle (docs/NEXT-RELEASE.md).

## Options

- **A. Extend the existing UI into a first-run wizard.** One UI, one code path. It needs the API up before any config: either the TLS listener starts by default on first run (a listener on a fresh box), or the operator creates a token on the console first. The second is safe but means the browser cannot be the first step.
- **B. A one-shot setup mode.** `dmzctl bootstrap --web` (or `dmzd setup`) starts an HTTPS listener on the LAN address only, for the length of the bootstrap. It refuses WAN-side addresses, prints a one-time code on the console, and closes itself after the first confirmed apply or after a timeout. The wizard calls the same step functions as `dmzctl bootstrap`, with no second copy of the logic.
- **C. A separate setup page or service, shipped on its own.** More to ship and audit; it talks to the box's API anyway, so it adds a second authority for no gain.
- **D. Later.** The CLI bootstrap stays the only first-run path; the web console comes after the first apply, through the existing UI (R-API-4).

## Recommendation

**B, scoped to the whole bootstrap plus the first configuration** (host check, adopt, takeover, secrets, review of the draft, validate, plan, apply, confirm), built as a front end over the same steps as `dmzctl bootstrap`. Reach: LAN only, the one-time code shown on the console (so a remote stranger on the WAN cannot start it), the listener closed when the job ends. It leaves the decisions about HA pairing (Q-CLI-13) to the same token rule, and changes no rendered output, so no golden moves. Build it after the current release gate, in the next cycle.

## Decision

Not decided.

## Actions

- [ ] Owner chooses the option and the scope (the whole bootstrap or the configuration only).
- [ ] Owner confirms the reach rule: LAN only, a one-time code on the console, closed on completion or timeout.
- [ ] When decided: a spec requirement in `docs/spec/api.md` (or a new `setup` area) with the named tests, the alert or doctor rows if any, and the `docs/PLAN.md` entry.
