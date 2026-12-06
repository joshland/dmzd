---
id: Q-PKG-4
title: "A dmzd-tools package for the operator's workstation"
status: decided
raised: 2026-11-05
decided: 2026-11-05
decider: owner
blocks: []
spec: []
related: [Q-REMOTE-1, Q-AI-1, Q-PKG-2]
kind: project
superseded_by:
---

# Q-PKG-4: A dmzd-tools package for the operator's workstation

## Question

The operator's workstation needs the client side without the daemon: `dmzctl`, `dmz-mcp`, the `dmzd-gateway` skill, `dmzctl migrate`, `diagram` and `secret`, docs and shell completions. How is it packaged?

## Context

`dmzd` (the daemon, root services, nftables, keepalived, tmpfiles) and `dmzd-features` exist; `terraform-provider-dmz` is a separate package for the workstation. `dmzctl` is both the on-box tool and the client; two packages cannot own the same file.

## Options

- A: `dmzd-tools` owns `/usr/bin/dmzctl`, `dmz-mcp`, the skill under `/usr/share/dmzd-tools/skills/`, docs and completions; `dmzd` depends on `dmzd-tools`. One binary, no duplication.
- B: `dmzd-tools` ships its own client-only binaries (`dmzctl-remote`). Cost: a second binary with a different name and drift.
- C: no new package; the workstation installs `dmzd`. Cost: pulls the daemon and its services onto a laptop.

## Recommendation

A, for Arch, Debian and RPM in the same step. The package contains no service and no root-only files; the skill is installed to a shared path and the post-install message prints the one-line link command (`ln -s /usr/share/dmzd-tools/skills/dmzd-gateway ~/.claude/skills/`), not touching home directories.

## Decision

Owner (2026-11-05), verbatim: "recommendation ok ... dmzd-tools is a good dependency."

Option A: `dmzd-tools` owns dmzctl, dmz-mcp and the skill; `dmzd` depends on `dmzd-tools`.

## Actions

- [x] PKGBUILD split (`dmzd-tools` first), Debian and RPM equivalents, `dmz-mcp` in all three lists (packaging/ only; not built or installed by a real package manager yet).
- [ ] CI package build and release artifacts: verify the Arch build (`packaging/ci/build-arch.sh`), the Debian and RPM builds, and that the release tarball and `gather.sh` pick up the new packages.
