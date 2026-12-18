---
id: Q-SEC-9
title: "Is every text of a document bounded by a character class, and what does the apply role keep?"
status: decided
raised: 2026-12-17
decided: 2026-12-17
decider: owner
blocks: []
spec: [docs/spec/security.md R-SEC-39 R-SEC-56 R-SEC-57 R-SEC-58, docs/spec/firewall.md R-FW-50, docs/spec/validation.md R-VAL-459]
related: [Q-SEC-2, Q-SEC-3, Q-FW-20, Q-WEB-16, Q-PKG-10]
superseded_by:
kind:
---

# Q-SEC-9: Is every text of a document bounded by a character class?

Decision: Yes: no control characters anywhere, a class per rendered field, secrets only in marked files; where a credential is sent needs admin.

## Question

An internal security audit of 2.5.6 found that names and addresses are checked well, but that a few free-text fields were only "a non-empty string". Since 2.5.0 people who are not root edit the
document from the web page. No requirement said that a text reaching a rendered file is bounded.

## Options

- **A. A strict class.** A value with a character outside it is refused. Cost: a document that holds such a value must be corrected before its next change.
- **B. Quote it in every renderer.** Cost: each target program has its own rules, and one missed writer is a hole again.

## Recommendation

A, with B where a renderer quotes already. None of the 194 documents in the repository (examples, snippets, test data) holds such a value.

## Decision

The assistant put these rules to the owner (2026-12-17) as what it would apply "unless you object": a strict set of characters for text that ends in a system file; a document with a value that is no
longer allowed is refused at its next change; `firewall.publish` never points to the firewalls' own or shared addresses; the provider or server of a dynamic DNS name with a stored key needs the admin
role. The owner had asked for the release ("yes, 2.5.7 is security fixes."), answered the question that went with the rules and did not object.

The Loki server's URL follows the same rule as the dynamic DNS server: it was found while the rule was built.

## Actions

- [x] R-SEC-56, R-SEC-57, R-SEC-58, R-FW-50; R-SEC-39 and R-VAL-459 amended (2.5.7).
