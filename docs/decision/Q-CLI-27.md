---
id: Q-CLI-27
title: "An anonymized configuration export for diagnosis and examples"
status: decided
raised: 2026-12-19
decided: 2026-12-19
decider: owner
blocks: [R-CLI-118]
spec: [cli.md R-CLI-104, cli.md R-CLI-118]
related: [Q-DIAG-1]
superseded_by:
kind:
---

# Q-CLI-27: An anonymized configuration export for diagnosis and examples

Decision: `dmzctl config export --anonymize`: addresses mapped prefix-preserving, names and free text replaced, refused when a raw identifier is left.

## Question

A user who sends a configuration for diagnosis has no way to anonymize it. `dmzctl config export` (R-CLI-104) removes the NIC bindings and the
secret values, but keeps every address, the host name, the domains, the comments and the DHCP reservations. `dmzctl diag --anonymize` (R-CLI-41,
R-CLI-42) anonymizes its archive and refuses to write one with a raw identifier left, but does not collect the configuration. `migrate scrub`
(R-MIG-22) anonymizes *Sense exports only.

## Options

- A: `dmzctl config export --anonymize`, built on `internal/anon` as `diag` is: IPs and MACs mapped prefix-preserving, names replaced, every
  free-text field replaced by a pseudonym, the same leak check; `--keep-map` to read the answer back. Cost: one inventory of free-text fields to keep.
- B: nothing new; the admin edits the export by hand. Cost: field details leak, and no two reports use the same disguise.

## Recommendation

A, with `diag` free to include such an export later.

## Decision

Owner (2026-12-19), verbatim: "ok, I think that I can use this method for complex field unit reports, as well as examples to [the UI developer] who is refining the UI"

(The name of the UI developer is left out: the repository is public.)

Option A: R-CLI-118. The anonymized export serves field reports and examples for UI work, so it must still validate and render (structure, networks
and routes intact).

## Actions

- [x] R-CLI-118 built: `config export --anonymize`, its test, the leak check.
- [x] R-CLI-104's bindings cover `uplinks` and `interfaces` (found while answering this question; c4f641b5).
