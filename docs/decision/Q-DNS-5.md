---
id: Q-DNS-5
title: "Lease names for dnsdist (dmz-leased): port it to Go, or ship the Zig daemon"
status: decided
raised: 2026-11-05
decided: 2026-11-05
decider: owner
blocks: []
spec: [formula:docs/spec/06-dns.md]
related: [Q-DNS-4, Q-CORE-4, Q-HA-9, Q-PKG-4]
superseded_by:
---

# Q-DNS-5: Lease names for dnsdist (dmz-leased): port it to Go, or ship the Zig daemon

## Question

The owner wants the DNS update tools of `../leaselinkd` integrated. That repository holds two products on one Zig core: `leaselinkd` (Kea lease events to OPNsense Unbound over its API) and `dmz-leased` (Kea lease events to a ledger, `/etc/dmz/dns-leases.lua` and a dnsdist reload; no secrets; built for dmzd, spec `../leaselinkd/docs/LEASED-SPEC.md`, about 5,400 lines of Zig, phases A to F built, rig and HA tests L-HA-1..5 open). Q-DNS-4 (decided 2026-10-27) already says to plan dmzd's side together with it, and nothing of that side exists yet: no `leased.json`, no Kea `run_script` hook entry, no unit, no package, `dns-client.lua` is root 0600.

## Context

In dmzd today (Go, `internal/ctl/dns/leases.go`, `internal/ctl/dhcp`): the lease naming rules (`LeaseNames`: single label, zone domain, conflicts, fixed names), the lease file writer (`LeaseFile`), a Kea lease reader, `register_leases` validation and the dnsdist side. `dmzctl dns leases --sync` is the stage-1 stand-in, run by hand or a timer. Missing is the daemon: an intake socket fed by a Kea hook, a durable ledger with TTL, the startup import and reconcile loop, the empty-Kea guard, coalesced reloads with backoff, metrics. dmzd's own build and packages (Arch, Debian, RPM) are Go only; Zig 0.17 is a build dependency the Go CI images do not have.

## Options

- **A: ship the Zig `dmz-leased` as it is.** A companion package built from the leaselinkd repository; dmzd does the work of the spec's section 10 (render `leased.json` and the Kea hook entry, enable the unit when a zone registers leases, group and file permissions, `dmzctl dns leases` calling `dmz-leased list --json`). Quickest to a working daemon; the code has its own tests. Cost: two languages, a Zig toolchain in packaging for three distributions, a second release train, and the names rules exist twice (Go and Zig) and must be kept equal.
- **B: port it to Go inside dmzd** (like the HA guard, Q-CORE-4): a `dmz-leased` mode of the existing binaries (the hook as `dmzd-hook` or a subcommand, the daemon as a dmzd component), reusing `LeaseNames`/`LeaseFile`/the Kea reader. Ledger: a single JSON or SQLite file (one dependency question for docs/dev/DEPS.md, pure-Go SQLite or none). Metrics join the exporter dmzd already has. The Zig behaviour and tests become the oracle (port the cases). Cost: the daemon, the reconcile loop and the empty-Kea guard are written again; the rig tests L-HA-1..5 still have to run.
- **C: A now, B later.** Ship the Zig daemon behind the interface of the spec's section 9 (the files, socket, JSON and unit names), so the Go port replaces it without touching dmzd's rendering.

## Recommendation

B, because the rules and the file writer are already Go, the rest is a small daemon, and it keeps one language, one build and one release. The section-10 work (render `leased.json`, the hook entry, unit, permissions, `dmzctl dns leases`) is identical in all options, so it is built first against the section-9 interface. The OPNsense Unbound product (`leaselinkd`) stays in its repository: dmzd is the resolver in its place, and the migrator's report can point at it for a site that keeps OPNsense DNS.

## Decision

Owner (2026-11-05), verbatim: "option B, port it to go, incorporate it into the dmzd fully since dns forwarding is a core feature."

Option B: the lease-names daemon becomes part of dmzd (Go), not a companion package; the Zig behaviour and tests are the oracle. The OPNsense Unbound product stays out. The interface work comes first.

## Actions

- [x] The interface work of LEASED-SPEC section 10 in dmzd: `leased.json` renderer, Kea hook entry, unit and permissions, `dmzctl dns leases` (needed in every option). Done 2026-11-06 (schema v2 only).
- [x] The daemon (B: Go, `internal/dnsnames`, `dmzd dns-names` and `dmzd dns-hook`; the Zig cases for names, ledger recovery, the empty-Kea guard and reload coalescing are ported). Not run against a real Kea yet.
- [ ] The rig blocks N7, N8 and the HA tests L-HA-1..5 (ask the owner before any dispatch).
- [ ] Design of the state, precedence, triggers and HA behaviour: docs/dev/design/dns-names.md (R-DNSN-1..7).
