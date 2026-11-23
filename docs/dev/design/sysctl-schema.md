# Schema v2: the `sysctl` section (design, provisional)

Decision: [Q-CFG-4](../../decision/Q-CFG-4.md), the owner's answers of 2026-11-03. First user: the HA link's IPv6 settings ([ha-linklocal.md](ha-linklocal.md) step 2).
v1 documents are unchanged (the goldens keep their bytes). The file stays `/etc/sysctl.d/90-dmz.conf`; the renderer builds it from a typed model.

## Shape

```yaml
schema_version: 2
sysctl:
  tuning:                       # vetted allowlist: tunable keys only, each with a type and a range
    net.core.netdev_max_backlog: 8000
    net.netfilter.nf_conntrack_max: 524288
  interfaces:                   # structured, per interface name (the names of the v2 links and zones); vetted per-interface keys
    ha0:
      ipv6: {disable: false, accept_ra: 0, forwarding: 0, addr_gen_mode: 0}
  dangerous:                    # any key, any value; the admin takes the risk
    net.ipv4.conf.all.rp_filter: 2
```

The section is machine-readable on purpose: a `gateway.yml` skill for LLMs will write it, so every key has a description, a type, a default and a range in the JSON Schema
(one catalogue, `internal/sysctl/catalogue.go`, generates the schema fragment and the docs).

## Rules

1. **Vetted allowlist (`tuning`, `interfaces`).** A key outside the catalogue is an error (`sysctl: <key> is not tunable; put it under sysctl.dangerous`). A value outside
   its range or type is an error. Defaults live in the catalogue.
2. **Critical keys are not tunable** (the owner: "disallowed from override"): the keys a requirement fixes, among them `net.ipv4.ip_forward`, `*.forwarding` on LAN
   and WAN, `rp_filter`, `accept_redirects`, `send_redirects`, `accept_source_route`, `nf_conntrack_tcp_loose`, the global `disable_ipv6`, `accept_ra` on a LAN. Setting one in
   `tuning` or `interfaces` is an error that names the requirement (R-NET-7, R-HA-14, R-V6-2, R-BGP-7, and so on).
3. **`dangerous` is the escape hatch** (the owner: "enough rope to blow your leg off"): it accepts any key, including the critical ones, and renders last so it wins.
   It is never silent. A key that alters a core feature (a critical key, or any key the catalogue marks `core`) is, in the owner's words (2026-11-03), "ultimately a
   validation error", and "even with dangerous overrides we should alert on that": the apply is allowed, but `validate` reports it as a **critical finding** (not a
   plain warning), the plan shows it, doctor lists it, the status JSON carries `sysctl_dangerous`, and it goes to the alert channel (AL-SYS-1, docs/admin/ALERT-CATALOGUE.md) while it is in effect.
   Any other dangerous key gets a warning in `validate` and `plan`.
4. **Automatic and visible** (the owner): a feature that needs sysctls adds them itself (`ha.link.mode: linklocal` adds the HA link's IPv6 settings), as ordinary entries in
   the rendered model, with a comment line naming the requirement or decision. They appear in the plan diff. An admin value for an allowlisted key wins over the automatic one;
   a critical automatic key cannot be overridden except under `dangerous`.
5. **Explicit defaults written back** (the owner): every catalogue key is rendered every time, with the admin's value or the catalogue default, so removing an entry restores
   the default at the next apply (`sysctl --system` never undoes a key on its own). The leading `-` stays for keys a kernel may lack.

## Owner's calls on the first catalogue (2026-11-03)

- **All proposed tunables stay**, including the conntrack timeouts and `rmem_max`/`wmem_max`: a progressive series of load and performance tests with the tunables will
  produce recommended values (step 7 below; method in [PERFORMANCE_TEST.md](../../ci/PERFORMANCE_TEST.md)). The catalogue's defaults are the current renderer's values until then.
- **Non-core critical keys become tunable with a warning**: `icmp_echo_ignore_broadcasts`, `tcp_syncookies`, `use_tempaddr`, `nf_conntrack_acct`, `nf_conntrack_timestamp`.
  Setting one is accepted and produces a warning in `validate` and `plan`. The admin can switch the warning off per key (`sysctl.silence: [key, ...]`; the warning for a
  dangerous or core key cannot be silenced). `acct` and `timestamp` stay overridden by `monitor.detail` where it applies, and say so in the warning.
- **Config-dependent defaults**: the catalogue holds the plain default; the renderer overrides it from the model where a feature fixes the value (`rp_filter` 2 with bird,
  `nf_conntrack_tcp_loose` 1 with HA, `disable_ipv6` 1 without IPv6). `Effective` takes those overrides as an argument.

## Open points (to settle in the implementation, not decisions)

- **A removed `dangerous` key has no known default.** Proposal: before the first override the apply records the kernel's current value in the state store, writes it back
  when the entry is removed, and says so in the plan.
- **Per-interface keys and interfaces that appear later** (VLANs, tunnels): `sysctl --system` runs before they exist. Proposal: render the per-interface keys in
  `90-dmz.conf` with the leading `-` and also apply them after the link comes up (the networkd `[Network]` keys `IPv6AcceptRA=`, `IPv6LinkLocalAddressGenerationMode=` where they exist).
- **Initial catalogue.** From the golden `90-dmz.conf`: the tunable ones are the `net.core.netdev_*` and conntrack sizing and timeout keys and the TCP buffer keys; the
  critical ones are the keys listed in rule 2. The implementer lists every key of `internal/render/sysctl.go` and sorts it into the two groups for review.

## Remaining steps (after step 1, `internal/sysctl`, done in cb2625e)

2. **Catalogue changes from the calls above**: a third group `Tunable+warn` for the five keys; `sysctl.silence` in the model; `Effective` takes the feature overrides;
   validation emits the silenceable warnings; tests. Small, in `internal/sysctl` only.
3. **Config and schema**: decode the `sysctl` section in the v2 loader (`internal/config`, `internal/model`); generate the JSON Schema fragment and a keys document from the
   catalogue (the source for the `gateway.yml` skill); the new error cases under v2 only, with golden error files.
4. **Renderer**: the section into `90-dmz.conf` for v2 (a v1 render stays byte-identical: the existing goldens prove it); the feature overrides; the automatic HA entries
   (when `ha.link.mode: linklocal` exists, [ha-linklocal.md](ha-linklocal.md) step 4); the dangerous section last; a golden for a v2 example with all groups.
5. **Plan, doctor and status**: the warnings, the critical findings and alerts for dangerous core keys, `sysctl_dangerous` in the status JSON, the plan diff of the section.
6. **Apply semantics**: removed entries rewritten to the default; a removed dangerous key restored from the value recorded in the state store (open point below); the
   per-interface keys applied after the link appears.
7. **Tuning campaign** (needs the rig, so each run is the owner's call): a progressive series on the performance test (P and Q), one tunable family at a time (backlog and
   budget, conntrack size and timeouts, socket buffers), each against the run 90 baseline, ending in recommended values and a section in PERFORMANCE_TEST.md. The catalogue
   defaults change only on that evidence.
8. **Docs and records**: DEVIATIONS row, the version bump (the section is a significant change: patch), README of the keys.

Steps 2 to 6 are code (a Sonnet low subagent each, reviewed); step 7 waits for rig time; steps 3 and 4 need no decision from the owner.
