---
id: Q-WEB-7
title: "Terraform as the primary route: who owns gateway.yml, how the first push and the token work, how the workstation mode ships"
status: decided
raised: 2026-11-21
decided: 2026-11-21
decider: owner
blocks: [R-WEB-46]
spec: [spec/webbs.md, spec/api.md, NEXT-RELEASE.md section 11]
related: [Q-API-1, Q-SEC-4, Q-WEB-2, Q-WEB-4, Q-WEB-6, Q-WEB-8]
superseded_by:
---

# Q-WEB-7: Terraform as the primary route

## Question

webbs gains an admin-workstation mode and a Terraform ending (NEXT-RELEASE section 11). Before the spec: who owns a node's `gateway.yml` once Terraform manages it, how does the first push reach a box that has no API yet, how does the API token reach the workstation, and how is the workstation mode shipped?

## Context

- The first push cannot use the API: the listener (R-API-3), the `api` service rule (R-API-8, Q-API-1 option A), a token and the certificate fingerprint must exist first.
- Hand edits to a node's `gateway.yml` did not take effect in the owner's field tests; under Terraform a hand edit is drift (NEXT-RELEASE section 11).
- The provider path (`dmz_config`, `dmz_secret`) is unproven against a real terraform or tofu (Q-SEC-4).

## Options

1. Ownership: Terraform owns it; the node's file owns it; a per-box marker.
2. First push: ssh transport (Q-API-1 B); API listener only (A); both.
3. Token: the admin mints it and webbs names the command; webbs fetches it over ssh; none for ssh.
4. Packaging: a split package from one PKGBUILD; only the full package; a static tarball.

## Recommendation

Terraform owns, ssh transport, admin mints the token, split package.

## Decision

Owner (2026-11-21), verbatim, ownership: "Terraform owns it (Recommended)"; then, in the same session: "Terraform is a primary route, but not the only route. _IF_ they use terraform, it is supposed to be terraform forever. If they don't want to use terraform, we will ahve to deal with everythign else differently."

1. **Two routes, one choice per box.** Terraform is the primary route, not the only one. A box that adopts Terraform stays Terraform's: the first `dmz_config` apply writes `managed_by: terraform` on the node; `dmzctl` and webbs install, edit and apply then refuse on it (Owner, verbatim: "Marker + refusal, explicit release (Recommended)"). Release is one deliberate local command (`dmzctl unmanage`, root on the node, logged, alerted by doctor), never through the API or webbs. A box that never adopts Terraform is local-managed: the node's `gateway.yml` is the owner and changes go through `dmzctl validate`, `apply --check`, `apply`, `confirm` (see Q-WEB-9).
2. **First push: the API listener only.** Owner, verbatim: "API listener only (option A)". The bootstrap document must therefore carry the `api` service in `lan_to_local`, the `serve --listen` address and a way to read the certificate fingerprint; a Terraform-ready check (`dmzctl host check --tf-ready`) says whether the box can be reached. The ssh transport (Q-API-1 B) is **not** built by this decision; it stays "not decided against".
3. **Token.** Owner, verbatim: "Admin mints it, webbs names the command (Recommended)". webbs never shows, carries or stores the token, in the page or in the console: it names `dmzd token create terraform` and where to put the result (`terraform.tfvars`). Principle 4 of the action plan holds.
4. **Packaging.** Owner, verbatim: "Split package from one PKGBUILD (Recommended)". A `dmzd-admin` package from the same PKGBUILD ships `dmzd-webbs`, `dmzctl` and the WebAssembly assets, with no daemon, units or kernel dependencies. Other-OS static builds are not part of this decision (memory note: other-distro packaging later).

## Actions

- [x] Owner answered (2026-11-21).
- [ ] Spec: R-WEB-46 onward (workstation mode, targets, the Terraform ending, the bootstrap contract and `--tf-ready`), the `managed_by` marker and `dmzctl unmanage` (R-CLI, R-API), `dmzd-admin` (R-WEB-27 amended, paths.md).
- [ ] Proof: a run of a generated plan with OpenTofu against a bootstrapped node (NEXT-RELEASE section 11).
