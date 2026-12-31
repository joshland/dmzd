# The two configuration files: node.yml and dmzd.yml

Requirements: R-CFG-58 to R-CFG-62 ([config](../spec/config.md)), R-CLI-101 ([cli](../spec/cli.md)); decisions Q-CFG-11, Q-CFG-12 and Q-CLI-21.

A box's configuration is two files in `/etc/dmz/`, both starting with `schema_version: 2`:

| File | Holds | Same on both nodes of a pair? |
|---|---|---|
| `node.yml` | what is true of **this node only**: the top-level keys `hostname`, `wan`, `lan` and `ha` | no: each node has its own |
| `dmzd.yml` | everything else: `firewall`, `vpn`, `dns`, `monitor`, `performance`, `time`, `api`, `routing`, ... | yes: the same text |

A key in the wrong file, or in both, is refused (`node.yml has the key firewall: it belongs in dmzd.yml`).

**`schema_version` says which layout the files have** (R-CFG-68, R-MIG-28, Q-CFG-19, 2.5.37): 2 is the two files, 3 the layout below (the zones and
the pair's HA keys in `dmzd.yml`). An upgrade of the package moves a box to the newest schema by itself (`dmzctl migrate upgrade --auto` in its
post-upgrade): the keys move, the configuration stays the same, the old files are kept as `FILE.bak-DATE`. `dmzctl migrate upgrade --check` lists what
is still pending and `dmzctl migrate upgrade` does it; the doctor warns (`config.upgrade`) until it is done. One step is never automatic: a `links:` left
in `dmzd.yml` (`dmzctl links legacy` decides whose links they are). A file with a newer schema than the installed dmzd reads is refused: upgrade dmzd.

**The zones are defined in `dmzd.yml`** (R-CFG-62, R-CFG-67, Q-CFG-20, 2.5.37): each zone's settings, its `dhcp` (pools, reservations, options),
`domain`, `dns`, `to_local`, `to_wan`, `ntp`, `remote_networks`, `mode` and `ipv6.ra`, sit under `zones:`, keyed by the zone's name, because both nodes of a
pair serve the same zone. `node.yml`'s `lan` entry of that name is this node's attachment to it: the link, this node's address, `secondary`, `network`
(split-ha) and the IPv6 address:

```yaml
# node.yml                         # dmzd.yml
lan:                               zones:
  - name: lan                        lan:
    match: {mac: "..."}                domain: home.arpa
    address: 10.20.0.2/24              remote_networks: [10.30.0.0/16]
                                       dhcp:
                                         range: [10.20.0.100, 10.20.0.199]
                                         reservations:
                                           - {name: printer, mac: "...", ip: 10.20.0.10}
```

A zone defined in `dmzd.yml` but not attached in `node.yml` is a warning on a single box (its settings are not used yet) and refused on an HA node:
both nodes of a pair serve every zone. A box split before 2.5.37 still has these keys inside `lan` in `node.yml` (before 2.1.16, `dhcp` too): they are
read as before, and the next `dmzctl edit` (or API write, or pair sync), or `dmzctl migrate split`, moves them to `dmzd.yml`. If both files have one,
`dmzd.yml`'s is used and `dmzctl apply` and the doctor warn (`config.zones`) until the `node.yml` copy is removed. A change confined to a zone's settings
is written without `dmzctl edit node`. The pair's zone sync carries `dhcp`, `domain`, `dns`, `to_local`, `to_wan` and `ipv6.ra`; set `ntp`,
`remote_networks` and `mode` on both nodes until it carries them too.
`dmzctl validate`, `plan`, `apply` and every other tool read the pair **merged**, as one document.

**HA timing is in `dmzd.yml` too** (R-CFG-63, 2.1.46): `ha.damping` and `ha.takeback.delay` and `.period` belong under `ha_timing:` in `dmzd.yml`.
dmzd writes none of them; the defaults hold until you set one, and [docs/snippets/ha-timing.yml](../snippets/ha-timing.yml) shows every one with its
default. A copy still under `ha:` in `node.yml` is read as before; if both files have a value, `dmzd.yml`'s is used and the doctor warns
(`config.ha_timing`); the next write moves it. The rest of `ha` (the role, the peer, the addresses, `takeback.mode` and `.max`) stays in `node.yml`.
The pair sync does not carry `ha_timing` yet: set it on both nodes.

**The pair's shared HA keys are in `dmzd.yml`** (R-CFG-66, Q-CFG-18, 2.5.37): `ha.vip` (every shared address), `vrid`, `auth_pass_file`,
`sync_key_file` and `sync_port` belong under `ha_shared:` in `dmzd.yml`, the same text on both nodes ([ha-shared.yml](../snippets/ha-shared.yml)).
`node.yml`'s `ha` keeps this node's own side: `enabled`, `role`, `interface` (the HA link and this node's address on it), `peer` and the rest; by
command, `dmzctl links role LINK ha --address CIDR --peer IP --as primary|secondary`. A copy still under `ha:` in `node.yml` is read as before; if
both files have a key, `dmzd.yml`'s is used and the doctor warns (`config.ha_shared`). `sudo dmzctl migrate split` on a box split before 2.5.37
moves them now (the configuration is unchanged, the old files are kept as `.bak-DATE`); the next write does the same. A second node then needs only
the first node's `dmzd.yml` and its own three HA facts.

## Who writes them

| Writer | File |
|---|---|
| `dmzctl takeover` (once; the admin names the WAN and the LAN, see [FIELD-RUNBOOK.md](FIELD-RUNBOOK.md)) | `node.yml`, and a minimal `dmzd.yml` |
| `dmzctl host adopt --write`, `dmzctl bootstrap` | the same pair |
| `dmzctl edit node` | `node.yml` (the only way to change a node key afterwards) |
| `dmzctl edit`, `dmzctl change`, Terraform, the API | `dmzd.yml`; a change to a node key is refused, with a pointer to `dmzctl edit node` |

## An old box with one gateway.yml

`gateway.yml` is the legacy one-file form. It keeps working for one more release. `dmzctl migrate split` splits it into `node.yml` and `dmzd.yml`
(comments kept, each top-level key to its file): it takes a restore point, keeps the old file as `gateway.yml.bak-DATE`, checks that the merged result equals the
original, and `--dry-run` shows what it would do and writes nothing. The first `dmzctl apply` on a box that still has only `gateway.yml` does the split by itself, once.

## A pair

Both nodes carry the **same** `dmzd.yml` and each its **own** `node.yml` (its host name, addresses and `ha` block: `ha.role`, the HA link address, the peer;
the shared HA values such as `vrid` and the VIPs are typed alike in both). Change `dmzd.yml` on one node and bring the other to the same text
([HA-SETUP.md](HA-SETUP.md), `dmzctl ha sync push`); `dmzctl validate --peer` checks the pair's shared keys. A node's `node.yml` is never copied to the other.

## Terraform and disaster recovery

Terraform manages `dmzd.yml` only (the `dmz_config`). To rebuild a node: install dmzd, run `dmzctl takeover` (or `dmzctl edit node` on a box that has the package
and a restore point) so that `node.yml` exists, then apply `dmzd.yml` from Terraform or from the other node. `node.yml` comes from the takeover or from `dmzctl edit node`,
never from Terraform.

## Snippets and examples

Complete one-file examples (`docs/snippets/`, `reference/examples/`) still work as they are: `dmzctl -c FILE validate FILE` reads a file that is not named `dmzd.yml` as one document.
