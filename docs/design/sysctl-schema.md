# Schema v2: the `sysctl` section (design, provisional)

Decision: [Q-CFG-4](../decision/Q-CFG-4.md), the owner's answers of 2026-11-03. First user: the HA link's IPv6 settings ([ha-linklocal.md](ha-linklocal.md) step 2).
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
   plain warning), the plan shows it, doctor lists it, the status JSON carries `sysctl_dangerous`, and it goes to the alert channel (PLATFORM-ALERTING) while it is in effect.
   Any other dangerous key gets a warning in `validate` and `plan`.
4. **Automatic and visible** (the owner): a feature that needs sysctls adds them itself (`ha.link.mode: linklocal` adds the HA link's IPv6 settings), as ordinary entries in
   the rendered model, with a comment line naming the requirement or decision. They appear in the plan diff. An admin value for an allowlisted key wins over the automatic one;
   a critical automatic key cannot be overridden except under `dangerous`.
5. **Explicit defaults written back** (the owner): every catalogue key is rendered every time, with the admin's value or the catalogue default, so removing an entry restores
   the default at the next apply (`sysctl --system` never undoes a key on its own). The leading `-` stays for keys a kernel may lack.

## Open points (to settle in the implementation, not decisions)

- **A removed `dangerous` key has no known default.** Proposal: before the first override the apply records the kernel's current value in the state store, writes it back
  when the entry is removed, and says so in the plan.
- **Per-interface keys and interfaces that appear later** (VLANs, tunnels): `sysctl --system` runs before they exist. Proposal: render the per-interface keys in
  `90-dmz.conf` with the leading `-` and also apply them after the link comes up (the networkd `[Network]` keys `IPv6AcceptRA=`, `IPv6LinkLocalAddressGenerationMode=` where they exist).
- **Initial catalogue.** From the golden `90-dmz.conf`: the tunable ones are the `net.core.netdev_*` and conntrack sizing and timeout keys and the TCP buffer keys; the
  critical ones are the keys listed in rule 2. The implementer lists every key of `internal/render/sysctl.go` and sorts it into the two groups for review.

## Steps

1. The catalogue and the typed model (`internal/sysctl`), with the validation and its errors (new golden error cases under v2 only).
2. The v2 JSON Schema fragment, generated from the catalogue.
3. The renderer: the section into `90-dmz.conf` (v2 only; a v1 render is byte-identical), the automatic HA entries, the dangerous section last.
4. Plan, doctor and status: the warnings and the `sysctl_dangerous` field.
5. Tests: table-driven validation, a golden for a v2 example with all three groups, a test that removing an entry restores the default. A DEVIATIONS row.
