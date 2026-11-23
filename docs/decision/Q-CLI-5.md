---
id: Q-CLI-5
title: "dmz-setup --edit: answering no to HA"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/13-cli.md R-CLI-37]
related: [Q-CLI-2]
superseded_by:
---

# Q-CLI-5: dmz-setup --edit: answering no to HA

## Question

Under `--edit`, answering "no HA" deletes the whole `ha:` section, as the formula does, which also drops the shared-WAN keys and the secret file path. Should it?

## Recommendation

Keep the section.

## Decision

Owner (2026-10-27), verbatim: "enabled: false and keep the rest, maybe another flag to purge it optionall"

Answering no sets `ha.enabled: false` and keeps every other key of the section. `dmz-setup --edit --purge-ha` removes the section instead. Without an existing `ha:` section nothing is added.

## Actions

- [x] `internal/ctl/setup`: enabled false, keep the rest; `--purge-ha`; `TestEdit_QCLI5_NoHAKeepsTheSection`
- [x] docs/dev/DEVIATIONS.md row
