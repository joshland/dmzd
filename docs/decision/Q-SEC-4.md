---
id: Q-SEC-4
title: "Setting a secret from the API and from Terraform"
status: open
raised: 2026-11-19
decided:
decider: owner
blocks: [Terraform management of HE, HA, peer and OSPF secrets]
spec: [spec/api.md, spec/security.md, spec/ai.md]
related: [Q-WEB-4, Q-SEC-2, Q-SEC-3]
superseded_by:
---

# Q-SEC-4: Setting a secret from the API and from Terraform

## Question

Owner (2026-11-19): "Can we set secrets from terraform and the api in general?" Today no: the API can change a config's `*_file` PATHS (admin scope, R-SEC-39) but has no endpoint that writes a file's CONTENT, so the Terraform provider cannot create `/etc/dmz/he/update.secret` or the HA keys. Q-WEB-4 made `dmzctl secret set` the default way in; should the API and the provider offer the same?

## Context

- Secret keys are one table (`internal/secretfiles`), files are confined to a directory per kind (R-SEC-41) and read through one door (R-SEC-38).
- Terraform state stores attribute values in clear unless the attribute is write-only (Terraform 1.11+ `write_only` attributes are never stored in state or plan).
- The API listener is TLS with bearer tokens of four scopes (R-API-2); key material is already served to the peer only (Q-SEC-2).

## Options

- A. No. Secrets stay a CLI/console step (`dmzctl secret`), Terraform manages only `*_file` paths. Cost: Terraform cannot bring a node up alone.
- B. A write-only endpoint `PUT /v1/secrets/<key>` (admin scope, TLS only, body size limited, 0600 file in the kind's directory, atomic, refuses an existing file without `force`, never readable back, value in no log, audit line, response or error) and a provider resource `dmz_secret` with a write-only `value` (never in state, requires Terraform 1.11 or newer). Cost: a secret crosses the network (TLS, admin token) and the provider grows a resource.
- C. B without Terraform: the endpoint and `dmzctl --host` only.

## Recommendation

B, with the endpoint gated to the `admin` scope and refused on a non-TLS listener, and a test that the value is in no output, audit line or state. A contract (docs/contracts/) is written before the build, as this is a new interface.

## Decision

Not decided.

## Actions

- [ ] Owner decides A, B or C.
