---
id: Q-WEB-18
title: "dmzd-uidemo kept off firewalls; the Advanced tab opens on dmzd.yml"
status: decided
raised: 2026-12-16
decided: 2026-12-16
decider: owner
blocks: []
spec: [spec/security.md R-SEC-53, spec/api.md]
related: [Q-WEB-14, Q-WEB-17, Q-CFG-14]
superseded_by:
kind:
---

# Q-WEB-18: dmzd-uidemo kept off firewalls; the Advanced tab opens on dmzd.yml

Decision: A test keeps development tools out of every package and rig build, and dmzd-uidemo refuses to start on a firewall; the Advanced tab opens on dmzd.yml, with node.yml beside it read only.

## Question

Owner (2026-12-16), verbatim: "How is the demo/demo-password account contolled, and how do we ensure that this test apparatus never makes it into production?"

Owner (2026-12-16), verbatim, on the Advanced tab: "By defauly, when we load the page, I think that the advanced tab should pre-populate with the dmzd.yml contents."

## Context

- dmzd-uidemo makes its one web user (`--user`, `--password`, `--role`; default `demo`, `demo-password`, `admin`) in a temporary folder removed at exit; it serves plain HTTP and lets a key through as if over TLS. Its box is pretend: a fake runner and files in memory.
- No package or rig build names it, but nothing failed if one did, and a copied binary would run anywhere.
- The Advanced tab's editor is one document sent whole to Plan and Apply; "Load from the box" (`GET /v1/config`) gives node.yml and dmzd.yml merged (R-CFG-59).

## Options and answers

1. A test that every program under `cmd/` is shipped or development-only, and that no package or rig build names a development-only one: **approved**.
2. dmzd-uidemo refuses to start as root, where dmzd is installed, or beside a running dmzd: **approved**.
3. The text of the Advanced tab when the page opens: **dmzd.yml only** (recommended), with Plan and Apply joining it to this node's node.yml on the box and node.yml shown read only; the other option was the merged document.

## Decision

As the answers above. A build tag that leaves dmzd-uidemo out of `go build ./...` was offered and not taken. On a box with one file (no node.yml), the editor holds that file, as before.

## Actions

- [x] R-SEC-53: the program lists test and the demo's refusal (on `ui-dev`, 7a9956ec).
- [x] Spec and build: the Advanced tab opens on dmzd.yml (R-API-34; on `ui-dev`, 9f410123). A save drops each file's heading comment: report-140.
