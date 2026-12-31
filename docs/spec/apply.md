# APPLY: apply

Imported on 2026-11-09 from the earlier spec of this area (docs/spec/README.md). Status and evidence name dmzd's tests and the rig. Differences from the inherited goldens are folded in below and listed in [../DEVIATIONS.md](../dev/DEVIATIONS.md).

Part A (12.1 to 12.14) is the apply engine **as built**: `dmzctl apply` runs dmzd's apply engine, which validates `gateway.yml`, turns the
renderers' Plan into data and installs it. The engine shall produce the files below, run the commands below in the order below and leave
the system in the stated state. Part B (12.15) is what dmzd adds; each requirement carries its own status (R-APPLY-48 to R-APPLY-56 are built).

Words: *file* = one entry of the plan's `files`; *component* = its `component` value; *handler* = a named action a changed file notifies;
*flush* = run every handler notified so far, then forget the notifications; *manage services* = the switch that lets apply start and stop services (off in tests)
(default true; 12.1). "Fails" = the apply stops with a non-zero exit and the given message; nothing after that step runs.
Paths are as on the host; dmzd prefixes every path it writes or stats with `dmz_root` (default empty, tests only), except where noted.

## 12.1 Entry point and switches

**R-APPLY-1** (built) `dmzctl apply [--check] [--tags T] [--force-network]` shall run the apply engine
in check mode and with diffs (with `--check`), restricted to the tags T (with `--tags`), and allowing the drop of the management
link's virtual devices (with `--force-network`); its exit status is the apply's.
The engine runs on the local host as root. Other callers: every `dmzctl` config edit runs it without
options after writing `gateway.yml` (unless `--no-apply`); `dmzctl vpn key rotate` runs it with `--tags vpn` (13-cli).

**R-APPLY-2** (built; TestServeOptions_RAPPLY2) Role switches. The defaults are the contract; the others exist for tests and operators. The daemon has one of them as a flag: `dmzd serve --no-resolv-conf` is `dmz_manage_resolv_conf=false` (the rig starts the daemon this way, so a daemon-path apply leaves the node's resolver alone).

| Switch | Default | Effect when not default |
|---|---|---|
| `dmz_config` | `/etc/dmz/gateway.yml` | another config path |
| `dmz_root` | `""` | prefix for every written path (render a tree for inspection; use with services and packages off) |
| `dmz_manage_services` | true | false: only files; no unit, handler, `nft`, `ip`, link or resolved action |
| `dmz_manage_packages` | true | false: no platform check, no pacman |
| `dmz_rename_links` | false | true: rename NICs now (R-APPLY-21) |
| `dmz_install_tools` | true | false: skip R-APPLY-44 |
| `dmz_manage_resolv_conf` | true | false: skip R-APPLY-40 |
| `dmz_allow_foreign_checkout` | false | true: accept a non-root-owned checkout (R-APPLY-44) |
| `dmz_validate` | true | false: no per-file `validate` |
| `dmz_set_owner` | true | false: no chown/chgrp (unprivileged test runs) |
| `dmz_force_network` | false | true: allow deleting the management device (R-APPLY-16) |

**R-APPLY-3** (built; TestDetect_RAPPLY3_Table, TestByOSFamily_RAPPLY3, TestPlatform_RAPPLY3_FedoraPasses, TestPlatformAndConflict, TestCheck_RAPPLY3_FedoraRows, TestFamilyValues_RAPPLY3_Debian, TestRender_RAPPLY3_DebianSbinPaths, TestRender_RAPPLY3_DebianFamily; Q-FED-1 supersedes Q-PKG-1's "Arch only" for Fedora; Q-PKG-9 adds Debian) With package management on, the apply shall fail unless the OS family is one of the
distribution table (`internal/distro`): `ID=arch` (or an `ID_LIKE` naming arch) is Arch Linux, `ID=fedora` is Fedora (checked on Fedora 45), `ID=debian` is Debian (Debian 13, amd64, Q-PKG-9); the Red Hat clones are not
Fedora and Ubuntu is not Debian: `dmz supports Arch Linux, Fedora and Debian only (set dmz_manage_packages=false to skip this check).` The same table says, per family, the package manager and the package names
(R-APPLY-43), the packages and sockets of systemd-networkd (R-CLI-52), the directory Kea accepts for its control socket (R-DHCP-3) and the file dnsdist reads (R-DNS-1).
Where Debian 13 differs (found on the bed, docs/dev/DEBIAN-PLAN.md) the table also says: the unit names (`kea-dhcp4-server.service` for `kea-dhcp4.service`, `chrony.service` for
`chronyd.service`; the plan, the handlers, the drop-in directories under `/etc/systemd/system/<unit>.d/` and `dmzctl status`, `ha status` and `dhcp history` use the family's name); the
directory of `nft`, `ethtool`, `conntrack`, `conntrackd`, `dhcpcd` and `nologin`, which the rendered files name by absolute path (`/usr/bin` on Arch and Fedora, where `/usr/sbin` is a link to
it; `/usr/sbin` on Debian); Kea's group, validator and control socket form (R-DHCP-3); chrony's file (R-TIME-3); BIRD's main file (R-APPLY-38: `/etc/bird.conf`, Debian
`/etc/bird/bird.conf`); and whether the distribution confines Kea and chronyd with AppArmor (R-SEC-50).
The daemon and `dmzctl apply` read `/etc/os-release` of the host; a model with no family renders as Arch, so the goldens do not depend on the host. `dmzd render` does not
read the host and always renders the Arch values. `dmzctl ha add` still installs on the second box with pacman and refuses a box without it: HA on Fedora is set up by hand until that is built ([not-built.md](not-built.md)).

## 12.2 Render: the plan

**R-APPLY-4** (built) The first
step shall read and validate the config and render the plan; it changes nothing and also runs in check mode. Failures, before anything is written:

| Case | Message |
|---|---|
| unreadable | `cannot read <path>: <strerror> (run dmz-setup first)` |
| not YAML | `<path>: invalid YAML: <parser text>` |
| invalid | `<path> is invalid:` then one `\n  - <error>` per error, in validation order (02-validation) |

**R-APPLY-5** (built) The plan has `files`, `services`, `packages`, `owned_globs`,
`vpn_namespaces`. Each file:

| Key | Meaning | Default |
|---|---|---|
| `path` | absolute install path | |
| `content` | exact bytes; always ends with `\n` (one is appended when missing) | |
| `mode` | octal permission bits | `0644` |
| `owner`, `group` | names | `root`, `root` |
| `component` | `hold`, `system`, `network`, `firewall`, `dhcp`, `dns`, `time`, `bird`, `vpn`, `ha`; anything else, or empty, is `other` | `other` |
| `notify` | handler names (12.5) or `vpn:<namespace>` | `[]` |
| `validate` | a command with `%s`, run on the new content before it replaces the file; empty = none | none |
| `has_secret` | the content contains `@@HA_SECRET@@` (computed) | |

Each service: `name` (unit), `component`, `enabled` (bool), `state` (`started`, `stopped`, or null = leave the run state alone).
`packages`: package names (deduplicated, first-seen order). `owned_globs`: glob patterns of paths dmzd owns (R-APPLY-41).
`vpn_namespaces`: namespace names; dmzd does not use this key (it uses `tunnels`, R-APPLY-35, and the `vpn:` notifies).

**R-APPLY-6** (built) A file that notifies a name that is neither a handler of 12.5 nor
`vpn:<anything>` shall fail the apply before any change: `file <path> notifies unknown handler '<name>' (known: <handler names sorted, ", ">, vpn:<ns>)`.

**R-APPLY-7** (built) Files are produced by the renderers in this order, and within one component they are installed in plan order:
sysctl, network, tunnel6, firewall, kea, dnsdist, knot, keepalived, sharedwan, radvd, conntrackd, bird, vpn. Services converge in plan order
within their component. The order of components on disk is R-APPLY-11, not the renderer order.

**R-APPLY-8** (built) Keys the render step adds to the plan for the apply (they are not in the goldens' `plan.json`):

| Key | Value |
|---|---|
| `links` | the NICs the config expects, `[{name, mac, match_name}]`: the WAN (with `ha.wan.shared`: the underlay name instead), the first LAN, the HA link, each without `link:`, then every `links:` entry of kind `ethernet` (R-APPLY-21) |
| `virtual_links` | `[{name, kind, parent, id}]` for every `links:` entry not of kind ethernet (`parent`, `id` = VLAN parent and id, else null), then the 6in4 device as `{name, kind: "sit", local, remote, ttl}` when `wan.ipv6.mode: tunnel` (`local` null = any) |
| `ha_ipv6` | HA configured and IPv6 on anywhere |
| `dns_enabled` | any LAN has `dns.enabled` |
| `wan_dns` | `wan.dns` addresses as strings |
| `tunnels` | WireGuard tunnel names |
| `ha_secret_file` | `ha.auth_pass_file`, or `""` |
| `ha_sync_key_file` | `ha.sync_key_file` with `ha.wan.shared`, or `""` |
| `bird_config_file` | `bird.config_file`, or `""` |
| `needs_ha_secret` | any file has `has_secret` |
| `stale` | R-APPLY-41 |

**R-APPLY-9** (built) The goldens' `plan.json` is JSON with sorted keys, indent 2, trailing newline: `files` is an
object keyed by path with `mode` written as an octal string with the `0o` prefix (`"0o644"`), `owner`, `group`, `component`, `notify` (sorted), `validate`
(string or null); `services` in plan order with `name`, `component`, `enabled`, `state`; `packages`, `owned_globs`, `vpn_namespaces` sorted.
dmzd carries `mode` as a 4-digit octal string (`"0644"`). The representation is not normative; the values are.

**R-APPLY-10** (built; TestSecret_RAPPLY10_26, TestSyncKey_RAPPLY10, TestSecret_RAPPLY10_MissingHoldsHAOnly; [Q-CLI-23](../decision/Q-CLI-23.md), report-115) Secret files are checked in the render step (before any change, in check
mode too, and whatever `--tags` selects). **A missing pair secret holds HA, it does not stop the apply** (owner, 2026-12-08: "Single failures create an inescapable cascade which ends up requiring intense manual labor that i want to avoid."): when `F` (with `needs_ha_secret`) or `K` below does not exist, the apply runs every other component (the NICs and their names, the networkd files with the HA NIC's address, the firewall), does not converge the `ha` component (keepalived, conntrackd, the HA guard: no file written, no unit enabled, started or stopped), never writes a file that carries the secret placeholder, skips the role replays of steps 22 and 22b, and adds to the report's non-fatal list `HA held: <missing files> missing, ...` with the way to the secrets (`dmzctl bootstrap` on the primary for the token, `dmzctl bootstrap --join TOKEN` here, `--primary ADDR` when the HA link is not up). The next apply with the secrets converges HA. A secret file that exists but fails a check below still refuses the whole apply.

| Check | Message |
|---|---|
| `F` exists (else HA held, above; the message is the one of a file that cannot be read as a regular file) | ``HA secret file F is missing, or is a symbolic link or not a regular file (ERR). On the primary `dmzctl bootstrap` makes it; on the secondary <the join hint>.`` |
| no group or other permission bits (any owner bits), owner root | `HA secret file F must be owned by root with mode 0600 (chown root: F; chmod 600 F); the VRRP password is in it.` |
| content with surrounding whitespace stripped is 1 to 8 characters | `The HA secret in F must be 1 to 8 characters (the VRRP PASS limit; keepalived rejects a longer one and the install step then fails with a bare "failed to validate").` |

With a non-empty `ha_sync_key_file` `K`: `K` exists, its mode is exactly `0600` or `0400`, owner root, else
`HA sync key file K is missing, or is not owned by root with mode 0600 (or 0400). Both nodes need the same content, at least 32 bytes (umask 077; head -c 48 /dev/urandom | base64 -w0 > K; copy it to the peer).`;
the stripped content is at least 32 characters, else `The HA sync key in K must be at least 32 bytes (the HMAC key of the guard's channel; the VRRP secret is too short for that).`
The owner checks are skipped when `dmz_root` is set. The stripped HA secret is kept for R-APPLY-26 and never logged.

## 12.3 Order of the apply

**R-APPLY-11** (built) The apply shall run these steps in this order. "Svc" = only with manage services;
"!check" = skipped in check mode.

| # | Step | Tags | Conditions | Req |
|---|---|---|---|---|
| 1 | load vars, platform check | always | packages on | R-APPLY-3 |
| 2 | render, secret checks | always | | R-APPLY-4 to 10 |
| 3 | packages | packages | packages on | R-APPLY-43 |
| 4 | tools | tools | tools on | R-APPLY-44 |
| 5 | runtime directories | always | | R-APPLY-12 |
| 6 | component `hold` (12.4) | firewall, network | | R-APPLY-13 |
| 7 | load the hold ruleset if `inet dmz` is absent | firewall, network | svc, !check | R-APPLY-13 |
| 8 | NetworkManager/netctl conflict check | network | svc | R-APPLY-14 |
| 9 | delete changed or removed virtual links | network | svc | R-APPLY-15 to 17 |
| 10 | components `system`, then `network` (12.4) | network | | |
| 11 | flush | network | | 12.5 |
| 12 | wait for the planned virtual links | network | svc, !check, step 9 changed | R-APPLY-18 |
| 13 | try-restart socket holders | network | svc, !check, step 9 changed | R-APPLY-19 |
| 14 | enable and start systemd-networkd | network | svc | R-APPLY-20 |
| 15 | link-name preflight | network, firewall, dhcp, dns, time, vpn, ha | svc | R-APPLY-21 |
| 16 | component `firewall` | firewall | | |
| 17 | component `dhcp` | dhcp | | |
| 18 | component `dns` | dns | | |
| 18b | component `time` (R-TIME-14; the step keeps number 18 so the later numbers stay) | time | | |
| 19 | component `bird` | bird | | |
| 20 | component `vpn` | vpn | | |
| 21 | component `ha` | ha | | |
| 22 | replay the VRRP state to `ipv6.sh` | ha, network | svc, !check, `ha_ipv6` | R-APPLY-22 |
| 23 | component `other` | always | | |
| 24 | stale removal | always | | R-APPLY-41, 42 |
| 25 | systemd-resolved and `/etc/resolv.conf` | network, dns | resolv on | R-APPLY-40 |
| 26 | flush | always | | 12.5 |

No component `system` file exists in any golden (sysctl is component `network`); the step is kept. Step 11 normally has nothing to run
(step 10 flushes at its own end, R-APPLY-24).

**R-APPLY-12** (built; TestApply_RAPPLY12_CreatesTheHoldDirectory) Before any component, these directories shall exist (created when missing, permissions of an existing directory never
changed, a new one gets the default umask): `/etc/bird`, `/etc/keepalived`, `/etc/conntrackd`, `/usr/lib/dmz/ha`, `/etc/dmz/vpn`; and
`/var/lib/dmz/ha`, created 0700 (the persistent hold of R-HA-59, read by keepalived: report-183).

**R-APPLY-13** (built; SR-003, SR-010; 04-firewall; TestHold_RAPPLY13_MainRulesetFollowsALoadedHold) The `hold` component (the hold ruleset `/etc/dmz/nftables.hold` and the
`nftables.service` drop-in, both notifying at most `daemon-reload`) is converged first. Then, with manage services and not in check mode,
`nft list table inet dmz` is run; when it exits non-zero, `nft -f /etc/dmz/nftables.hold` is run (a failure fails the apply). The hold
is never loaded over an existing `inet dmz` table. When the hold was loaded in this run, the main ruleset is loaded after it (the
`reload nftables` handler) even when no file changed: the hold is a stopgap, and a node whose table was flushed while its files stayed current
must not keep it (report-94).

**R-APPLY-14** (built) With manage services, the apply shall fail when `systemctl is-active NetworkManager.service` prints `active` or when
`systemctl list-units --state=active --no-legend --plain netctl@*.service netctl-auto@*.service` prints anything:
`Another network manager is active (NetworkManager.service or netctl). It would fight systemd-networkd over the same links. Stop and disable it first (systemctl disable --now NetworkManager), then re-run.`
Runs in check mode too.

## 12.4 Virtual links and link names

systemd-networkd creates a netdev when its `.netdev` appears and never changes or removes it afterwards (rig phase V, run 62).

**R-APPLY-15** (built; rig phase V; Q-V6-1) With manage services, before the network files are
installed, the apply shall delete every live device that dmzd made or claims and whose definition changed or left the config:
- live state: `ip -d -j link show`, per device `kind` (`linkinfo.info_kind`), VLAN `parent` (`link`, VLAN only), VLAN `id`, `master`, and for a
  tunnel `local` (absent = `any`), `remote`, `ttl`. A failing `ip` fails the apply: `ip link show failed: <stderr>`.
- old names: the `Name=` value (`^Name=(\S+)`, multiline) of each file `/etc/systemd/network/*-dmz-link-*.netdev` and `*-dmz-tunnel-*.netdev`,
  files in sorted path order; unreadable files are skipped.
- candidates: old names, then planned `virtual_links` names, without duplicates. A candidate is skipped when it is not live or its live kind is
  not one of `vlan`, `bond`, `bridge`, `sit`.
- dropped when: not planned (`no longer in links:`); live kind differs (`is a <live>, the plan wants a <planned>`); VLAN parent or id differs
  (`VLAN <id> on <parent>, the plan wants VLAN <id> on <parent>`); tunnel `(local, remote, ttl)` differs, planned local null = `any`
  (`tunnel <l> -> <r> ttl <t>, the plan wants <l> -> <r> ttl <t>`). Bond and bridge options are not compared.
- order: VLANs first, then the rest, each group in candidate order (deleting a bridge or bond takes its VLANs with it).
- each drop: `ip link del <name>`; a non-zero exit fails the apply (`cannot delete <name>: <stderr>`) only when `ip link show <name>` still succeeds.
- the step reports "changed" when at least one device is dropped (steps 12, 13). In check mode nothing is deleted and the drops are reported.

**R-APPLY-16** (built) The management device is
`dev` of `ip -j route get <client>`, `<client>` being the first field of `$SSH_CONNECTION` of the process that runs the apply (unset or empty:
no management device; a failing or unparsable `ip`: none). Unless `dmz_force_network`, a drop that is the management device, or the master
of the management device, is blocked; any blocked drop fails the apply before anything is deleted, in check mode too:
``this apply would delete <blocked, ", ">, the link your management session (<dev>) uses; run it from the console, or accept the cut with `dmzctl apply --force-network` ``.

**R-APPLY-17** (built) After the deletions (not in check mode), every `.netdev` file found in R-APPLY-15 whose `Name=` is not a planned virtual
link shall be removed (errors ignored), so that the coming `networkctl reload` does not create it again. This happens whether or not the device was live.

**R-APPLY-18** (built; Q-APPLY-9; TestNewLinkWaited_RAPPLY18, report-118) When R-APPLY-15 dropped something (not in check mode), after the network files and their handlers, the apply shall
wait for every planned virtual link (all of them, not only the dropped ones): `ip link show <name>` until it exits 0, at most 21 attempts
(1 + 20 retries) 1 s apart; then the apply fails. When nothing was dropped, the same wait runs after step 14 (systemd-networkd started), so a
link new in this apply exists before the components that bind it (`kea-dhcp4 -t` refuses an absent interface); a link that exists answers at the first look.

**R-APPLY-19** (built) In the same case it shall then run, once,
`systemctl try-restart kea-dhcp4.service knot-resolver.service dnsdist.service`, and with `keepalived.service conntrackd.service` added only when
a dropped device is an interface they bind: the WAN (the underlay with a shared WAN), a LAN zone or the link it rides, the HA link
(`Extras.HAInterfaces`; TestDropRunsAndWaits_RAPPLY15_19, TestDropRestartsHADaemons_RAPPLY19, TestHAInterfaces_RAPPLY19; report-26).
(Kea binds raw sockets to the interface index.) Restarting keepalived on the active node moves the VIPs and restarting conntrackd empties the
sync state, so removing an unrelated VLAN must not do either (rig run 646). radvd, bird, dmz-ha-guard and dmz-vpn@ are not in the list.

**R-APPLY-20** (built) With manage services: `systemd-networkd.service` enabled and started (not restarted when running).

**R-APPLY-21** (built; Q-NET-1) With manage services, the apply shall check that every entry of `links` (R-APPLY-8)
exists under its configured name (`ip -j link show`, `ifname`):
- not in check mode, a missing name whose NIC is administratively down (no `UP` in its `flags`: nothing uses it, so nothing drops) is renamed
  now, with or without `dmz_rename_links` (a zone added to a running box, report-50); with `dmz_rename_links`, every missing name is renamed now from its current name = the `ifname` whose `address` equals
  the entry's MAC, else the entry's `match_name`; an entry with neither is skipped. Command: `sh -ec 'ip link set dev "$0" down; ip link set dev "$0" name "$1"; ip link set dev "$1" up' <old> <new>`.
  Then, when a name was renamed or `dmz_rename_links` is set, `networkctl reload`. Tests: `TestPreflight_RAPPLY21`,
  `TestPreflight_RAPPLY21_AnIdleNICIsRenamedWithoutTheOption`.
- links are read again; if any entry is still missing (not in check mode) the apply fails with (one line per missing entry, MAC `n/a` when empty):

```
These interfaces are not named as configured yet:
  <name>  (MAC <mac>)
The .link files are installed, but a NIC is only renamed when udev next
processes it. Either reboot and run the apply again, or re-run with
-e dmz_rename_links=true to rename them now (each link drops briefly, so use
the console, not an SSH session over one of them).
```

**R-APPLY-22** (built; 07-ipv6, 10-ha) With manage services, not in check mode, and `ha_ipv6`, after the `ha` component the apply shall run
`[ -x /usr/lib/dmz/ha/ipv6.sh ] && [ -s /run/dmz/ha.state ] && /usr/lib/dmz/ha/ipv6.sh "$(cat /run/dmz/ha.state)" || true`
(keepalived runs the notify script only on a state change; an apply that recreated the tunnel or the script must hand it the current state).
It never fails and never reports a change.

## 12.5 Converging one component

**R-APPLY-23** (built) A component's files and services are those whose `component` equals its name; for
`other`, those whose component is none of `hold, system, network, firewall, dhcp, dns, time, bird, vpn, ha`
(tested: test_converges_and_is_idempotent installs a file of component `something-new`).

**R-APPLY-24** (built) Converging component C shall run, in order:
1. `vpn` with non-empty `tunnels`: WireGuard keys (R-APPLY-35). `dns` with `dns_enabled`, not in check mode: console key (R-APPLY-36).
2. create the parent directory of every file (missing only, no mode).
3. `ha` with at least one file: `/run/dmz` and the track file (R-APPLY-37).
4. `dns` with `dns_enabled`: console key group and mode (R-APPLY-36).
5. install the files without `has_secret`, in plan order; then the files with `has_secret` (R-APPLY-25, 26).
6. `bird` with a non-empty `bird_config_file`: the `/etc/bird.conf` link (R-APPLY-38).
7. notify the handlers of the changed files (R-APPLY-27); flush.
8. `firewall` with manage services and `/etc/nftables.conf` in the plan: enable `nftables.service` (R-APPLY-33).
9. `dns` with `dns_enabled`: flush again (no effect as built: step 7 already flushed); then free port 53 (R-APPLY-39).
10. converge C's services (R-APPLY-32).

**R-APPLY-25** (built; TestGoldenValidators_RAPPLY25 runs each of these validators over every golden file in CI, job `validators`) Installing a file:
- the file is changed when its content, mode, owner or group differ from the plan (owner and group only with `dmz_set_owner`); an unchanged
  file is not touched and notifies nothing.
- a changed file is written to a temporary file in the target directory and renamed over the target (atomic); no backup copy is kept (SR-021).
- with `dmz_validate` and a non-empty `validate`, the command (with `%s` replaced by the temporary file's path) runs first; a non-zero exit
  leaves the old file in place and fails that file.
- a failed file does not stop the other files of the same step: all are attempted, then the apply fails. Files already installed by then stay
  installed, and no handler of the component is notified (R-APPLY-28).

| Validate command (exact) | File |
|---|---|
| `/usr/bin/nft -c -f %s` | `/etc/dmz/nftables.hold`, `/etc/dmz/nftables.nft`, `/etc/dmz/vpn/<ns>.nft` |
| `kea-dhcp4 -t %s` | `/etc/kea/kea-dhcp4.conf` |
| `dnsdist --check-config -C %s` | `/etc/dnsdist.conf` |
| `kresctl validate %s` | `/etc/knot-resolver/config.yaml` |
| `keepalived -t -f %s` | `/etc/keepalived/keepalived.conf` (after the secret is substituted) |
| `bird -p -c %s` | `/etc/bird/dmz-vpn.conf` |

**R-APPLY-26** (built) In a `has_secret` file every `@@HA_SECRET@@` shall be replaced by the HA secret
(R-APPLY-10) before comparing, validating and writing; nothing about these files (content, diff) is logged. No file on disk ever contains the placeholder.

**R-APPLY-27** (built) After step 5, the notified set = the union of `notify` of the changed files (plain and secret). Names `vpn:<ns>` are
removed from it; each `<ns>` is added to a pending namespace list, and when there was at least one, the handler `reload vpn namespaces` is
notified. The flush in step 7 runs them; after it the pending namespace list is emptied.

**R-APPLY-28** (built) A failure anywhere stops the apply; handlers that were notified but not yet flushed do not run, in this apply or (the
files now being unchanged) in the next one. The engine itself does not roll back: components converged before the failure stay converged. The daemon path (R-APPLY-52, R-APPLY-53) wraps the engine and restores the snapshot on a failed or unconfirmed apply.

## 12.6 Handlers

**R-APPLY-29** (built; HandlerCoverage) Handlers and their exact action. A flush runs each notified handler
once, **in the order of this table** (not in notification order). All are skipped without manage services; in check mode the command
handlers are skipped and the unit handlers report a change without acting.

| # | Name | Action |
|---|---|---|
| 1 | `daemon-reload` | `systemctl daemon-reload` |
| 1b | `set hostname` | `hostnamectl set-hostname <the name in /etc/hostname>` (R-CFG-64); nothing without that file. Its file is component `other`, so it runs in that component's flush, after `firewall`'s (report-144) |
| 1a | `reload apparmor` | R-SEC-50: for `usr.sbin.kea-dhcp4` and `usr.sbin.chronyd`, where `/etc/apparmor.d/local/<profile>` and the profile exist, `apparmor_parser -r -W /etc/apparmor.d/<profile>`; nothing when `apparmor_parser` is missing or `aa-enabled -q` fails; a parser failure fails the handler (after 1; the rows below keep their numbers) |
| 2 | `reload sysctl` | `sysctl -e -p /etc/sysctl.d/90-dmz.conf` (dmzd's own file only: report-48, TestReloadSysctl_RAPPLY6_OnlyDmzdsOwnFile) |
| 3 | `reload networkd` | `networkctl reload` |
| 4 | `reload nftables` | `nft -f /etc/nftables.conf` (only the `inet dmz` table is replaced, atomically; the ruleset is never flushed) |
| 5 | `restart dmz-nic-tune` | `systemctl restart dmz-nic-tune.service` |
| 5a | `apply shaping` | `/usr/lib/dmz/shaping.sh reapply` (R-APPLY-60; between 5 and 6; the rows below keep their numbers) |
| 5b | `restart publish`, `reload publish` | R-FW-49: `systemd-sysusers` for the proxy's account, stop `dmz-publish.service`, restart `dmz-publish.socket`, start the service; or reload the service (restart it when it is not running). Right after `reload nftables`; a restart replaces a reload; never fails the apply |
| 6 | `restart kea` | `systemctl restart kea-dhcp4.service` |
| 7 | `restart knot-resolver` | `systemctl restart knot-resolver.service` |
| 8 | `restart dnsdist` | `systemctl restart dnsdist.service`; on failure print `systemctl status --no-pager -l dnsdist.service \| tail -20`, `journalctl --namespace='*' -u dnsdist.service -n 30 --no-pager`, `ss -lunp \| grep ':53 '`, `ls -ld /etc/dmz /etc/dmz/dns-*`, `runuser -u dnsdist -- dnsdist --check-config 2>&1 \| tail -20`, and fail |
| 9 | `reload dnsdist` | R-APPLY-30 |
| 10 | `restart keepalived` | `systemctl restart keepalived.service` |
| 11 | `reload keepalived` | `systemctl is-active --quiet keepalived.service && systemctl reload keepalived.service \|\| systemctl restart keepalived.service` (restart when not active or when the reload fails) |
| 12 | `reload dmz-ha-guard` | `systemctl is-active --quiet dmz-ha-guard.service && systemctl reload dmz-ha-guard.service \|\| true` (never fails; nothing when stopped) |
| 13 | `restart dmz-ha-guard` | `systemctl restart dmz-ha-guard.service` |
| 13a | `restart dhcpcd-wan` | only where the shared WAN device exists (R-SW-46): `dhcpcd -f /etc/dmz/dhcpcd-wan.conf -x <wan>`, then `dhcpcd -f /etc/dmz/dhcpcd-wan.conf -b <wan>` (fails when the start fails); elsewhere nothing (between 13 and 14; the rows below keep their numbers) |
| 14 | `restart conntrackd` | `systemctl restart conntrackd.service` |
| 15 | `restart journald@dmz-dns` | `systemctl restart systemd-journald@dmz-dns.service` |
| 16 | `reload bird` | `systemctl reload-or-restart bird.service` |
| 17 | `reload vpn namespaces` | for each pending namespace (R-APPLY-27), in order: `systemctl reload-or-restart dmz-vpn@<ns>.service` |
| 17a | `restart strongswan` | `systemctl try-restart strongswan.service` (R-IPSEC-5: a change of `strongswan.d/zz-dmzd.conf`; appended after 17, the rows below keep their numbers) |
| 17b | `reload swanctl` | when `strongswan.service` is active: `swanctl --load-all --noprompt` (fails the apply when it fails); when it is not: a note, nothing else (R-IPSEC-5, R-IPSEC-6: after row 17, so the XFRM interfaces exist) |
| 18 | `restart chrony` | `systemctl restart chronyd.service` (R-TIME-14; the handler table is a total order and this row was appended) |
| 19 | `update ddns` | `systemctl start dmz-ddns-update.service`, then each name's result from `/var/lib/dmz/ddns.json` is printed; never fails (R-DNS-30, Q-DNS-13; appended, runs last) |

Flush points: the end of each component (R-APPLY-24 step 7, and step 9 for `dns`), step 11 and step 26 of R-APPLY-11. Handlers notified
outside a component: `reload bird` by the `/etc/bird.conf` link (runs in the `bird` flush) and `daemon-reload` by stale removal (runs in the final flush).

**R-APPLY-30** (built; 06-dns) `reload dnsdist`: when `systemctl is-active --quiet dnsdist.service` fails, print
`reloaded: not running, it reads the data when it starts` and succeed; else run `dnsdist -C /etc/dmz/dns-client.lua -c -e 'dmzReload()'`
(the console client, key from `/etc/dmz/dns-console.key`, console `127.0.0.1:5199`). The handler fails unless its stdout contains `reloaded`
(`dmzReload()` returns `reloaded: <n> names (<n> from leases, <n> lease names ignored), <n> routes`, or `error: <text>` with the old data
left in force). There is no restart fallback. A `restart dnsdist` in the same flush replaces the reload (the restart has read the data, and the console is not open the moment it returns); R-APPLY-36's new key notifies that restart.

**R-APPLY-31** (built) The action descriptions in the plan are informative; the actions of R-APPLY-29 are the
contract. They differ for `reload nftables` (text: `systemctl reload nftables`), `reload bird` (text: `systemctl reload bird`) and
`reload dnsdist` (text: "restart when the console does not answer"; no such fallback exists).

## 12.7 Services

**R-APPLY-32** (built) With manage services, each service of the component is converged in plan order: enable or disable it per `enabled`;
`state: started` = start when not active (a running unit is not restarted); `stopped` = stop when active; null = run state untouched.
Disabling a unit that does not exist is not an error (`Could not find the requested service`); every other failure, of any service, prints
the dnsdist diagnostics of R-APPLY-29 row 8 (without failing on them) and fails: `a service did not start (see above)`.
The services per feature are in the goldens' `plan.json`; a feature that is off lists its unit with `enabled: false, state: stopped`
(`kea-dhcp4`, `knot-resolver`, `dnsdist`, `keepalived`, `conntrackd`; `radvd` only when IPv6 is on), except bird, which is the operator's and
is never stopped. `radvd` under HA is `enabled: false, state: null` (the notify script runs it).

**R-APPLY-33** (built; 04-firewall) `nftables.service` is enabled and never started by the apply (a oneshot loader; its drop-in loads the hold
then the real ruleset at boot). The running ruleset is loaded by R-APPLY-13 and the `reload nftables` handler.

**R-APPLY-34** (built) Units are started component by component, in the order of R-APPLY-11, each after its component's flush: network (dmz-nic-tune, systemd-networkd, dmz-he-update.timer), firewall (nftables enable), dhcp (kea),
dns (dnsdist, knot-resolver), time (chronyd), bird (bird), vpn (dmz-vpn@<ns>), ha (keepalived, conntrackd, radvd, dmz-ha-guard).

## 12.8 Secrets and keys outside the plan

**R-APPLY-35** (built; 08-vpn) For each name `T` in `tunnels`: `/etc/dmz/wg` and `/etc/dmz/wg/T` are
directories mode 0700 (enforced on existing ones); when `/etc/dmz/wg/T/private.key` is missing: `umask 077 && wg genkey > /etc/dmz/wg/T/private.key`;
when `public.key` is missing: `umask 022 && wg pubkey < .../private.key > .../public.key`. Existing keys are never rewritten (rotation:
`dmzctl vpn key rotate`). Key material is never logged. Not in check mode.

**R-APPLY-36** (built; 06-dns; TestConsoleKeyRestartsDnsdist_RAPPLY36, TestConsoleKey_RAPPLY36_FamilyGroup) With `dns_enabled`, not in check mode: when `/etc/dmz/dns-console.key` is missing,
`mkdir -p /etc/dmz && umask 077 && openssl rand -base64 32 > /etc/dmz/dns-console.key` (created once; a later apply never replaces it). Then,
with `dmz_set_owner` and when the family's dnsdist group exists (`dnsdist`; Debian `_dnsdist`, R-APPLY-3): owner root, that group, mode 0640 (dnsdist reads it at start; local KVM bed 2026-12-15: with the Arch name a Debian key stayed root-only and the next reload found no console). A key created now notifies `restart dnsdist`: `dnsdist.conf` opens the console only when the key exists as dnsdist starts, so a dnsdist that came up without the key has no console (rig run 220: a rollback had started it that way).

**R-APPLY-37** (built) In the `ha` component with files, before any file is
installed: `/run/dmz` exists, and `/run/dmz/ha.maint` is created with content `0\n`, mode 0644, only when missing (never overwritten, never
reported as a change). `keepalived -t` exits 5 for a missing `track_file`, and `/run` is empty after a boot.

**R-APPLY-38** (built; 09-bird) BIRD's main file is `/etc/bird.conf` (Debian: `/etc/bird/bird.conf`, R-APPLY-3; the paths below name Arch's). With `bird_config_file` `B` ≠ `/etc/bird.conf`, `B` existing,
and `/etc/bird.conf` not already a symlink to `B`: a regular `/etc/bird.conf` is first copied to `/etc/bird.conf.dmz-orig` (only when that does
not exist; mode preserved), then `/etc/bird.conf` becomes a symlink to `B` (replacing what was there); notifies `reload bird`. `B` missing: nothing.

## 12.9 systemd-resolved and resolv.conf

**R-APPLY-39** (built; rig run 92; TestFreePort53_RAPPLY39_BeforeDnsdistStarts, report-46) In the `dns` component with `dns_enabled`, manage services, not in check mode, before the services start:

```sh
ss -H -lun | grep -Eq '127\.0\.0\.5(3|4)(%lo)?:53' || exit 0
mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/dmz-nostub.conf
if [ -s /run/systemd/resolve/resolv.conf ]; then
  cp /run/systemd/resolve/resolv.conf /etc/resolv.conf.dmz-new && mv -f /etc/resolv.conf.dmz-new /etc/resolv.conf
fi
systemctl restart systemd-resolved.service
echo freed
```

(changed when it prints `freed`; paths not prefixed by `dmz_root`). It runs before the dns component's handler flush, whose `restart dnsdist` would otherwise fail on a running stub (report-46), and again at step 9. dnsdist binds the wildcard on port 53; resolved keeps running as a
plain client resolver with its real upstream list in `/etc/resolv.conf` until R-APPLY-40, so the host never loses DNS. The drop-in is not
owned and is never removed.

**R-APPLY-40** (built; Q-DNS-12) With `dmz_manage_resolv_conf`, after stale removal:
- resolver list: with `dns_enabled`: `[127.0.0.1]` when manage services, not in check mode, and `systemctl is-active dnsdist.service` prints
  `active`, else empty; without `dns_enabled`: `wan_dns`.
- list non-empty and manage services: `systemd-resolved.service` disabled and stopped (a missing unit is not an error).
- list non-empty: `/etc/resolv.conf` replaced (a symlink there becomes a regular file), mode 0644, content `# Managed by dmzd\n`
  then `nameserver <a>\n` per address in order. Empty list: `/etc/resolv.conf` and resolved are left alone.

## 12.10 Stale files

**R-APPLY-41** (built) `stale` is computed
in the render step, before anything changes: every path matching an `owned_globs` pattern (shell glob: `*` matches no `/` and no leading `.`)
that is a regular file or a symlink, does not end in `~`, and is not a plan file path; sorted. Every renderer owns its paths whether or not its
feature is on, except shared WAN (R-SW-12: owned only with `ha.wan.shared`); `/etc/systemd/system/dmz-vpn@.service` is not owned. The owned globs are listed in 16-paths.

**R-APPLY-42** (built) Stale removal, after the `other` component:
1. namespaces gone = stale paths matching `^/etc/dmz/vpn/[^/]+[.]json$`, the name being the basename without `.json`; with manage services each
   `dmz-vpn@<ns>.service` is stopped and disabled first (a missing unit is not an error), so a namespace never outlives its state file.
2. every stale path is removed; a removal notifies `daemon-reload` only. No other handler runs for a removed file (no `networkctl reload`,
   `sysctl --system`, `nft`).

## 12.11 Packages

**R-APPLY-43** (built; TestPackages_RAPPLY43, TestPackages_RAPPLY3_RAPPLY43_Families, TestPackages_RAPPLY43_QueryFailure, TestNames_RAPPLY43, TestParseMissing_RAPPLY43, TestQueryOK_RAPPLY43, TestCommands_RAPPLY43) With package management: wanted = `nftables`, `iproute2`, `python-yaml`, then the plan's
`packages`, deduplicated; these are Arch names, and the family of the host (R-APPLY-3) maps them to its own (Fedora: `iproute2` is `iproute`, `python-yaml` is `python3-pyyaml`, `kea` is `kea` and `kea-hooks`;
the plan and the goldens keep the Arch names). **Arch:** `pacman -T <wanted...>` (also in check mode; exit 0 or 127 accepted, anything else fails); every non-empty stripped
output line is a missing package. In check mode: report `would install: <missing, " ">`; otherwise, when any are missing,
`pacman -S --needed --noconfirm <missing...>` (no database refresh). **Debian** (Q-PKG-9): `kea` is `kea-dhcp4-server`, `conntrack-tools` is `conntrack` and `conntrackd`, `bird` is `bird2`, `dhcpcd` is `dhcpcd-base`, `strongswan` is
`strongswan-swanctl` and `charon-systemd`, `keepalived` also brings `iputils-arping` and `iputils-ping`, `python-yaml` is `python3-yaml`. The query is a `sh -c` loop that prints each name
`dpkg-query` does not report as `ii` (exit 0 only); the install is a `sh -c` script: a temporary `/usr/sbin/policy-rc.d` that exits 101 (unless one exists), `apt-get -q update`, `apt-get -q -y
-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install <missing...>` with `DEBIAN_FRONTEND=noninteractive`, then `systemctl disable` of every unit file the install
enabled. Debian starts and enables a daemon when its package is installed; with this the services step alone decides what runs, as on the other families (TestPackages_RAPPLY43_Debian).
**Fedora:** `rpm -q <names...>` (any exit accepted while stderr is empty: rpm exits with the number of names it did not find); each `package X is not installed` line is a missing package X;
install with `dnf -y install <missing...>`; the report lines and the check mode are the same. A failed query or install fails the apply as `<pacman -T|pacman -S|rpm -q|dnf install> failed: <stderr>`. Per-feature packages (renderer: package):
sysctl: `wireguard-tools`, `conntrack-tools`, `ethtool` (always); firewall: `nftables`; kea: `kea`; dnsdist: `dnsdist`; knot: `knot-resolver`;
keepalived (HA): `keepalived`, `conntrack-tools`; conntrackd (HA): `conntrack-tools`; radvd (HA with RA): `radvd`; bird (uses bird): `bird`;
vpn (namespaces): `wireguard-tools`, `iproute2`; sharedwan: `dhcpcd`, `iputils`. Only when the feature is on, except the sysctl ones.

## 12.12 Tools

**R-APPLY-44** (built; TestPaths_RAPPLY44_RCLI1_RenderedFilesRunInstalledBinaries; SR-028) Nothing is installed as tools by the apply. dmzd is a binary and has no tools-install step; the files that units reference (`/usr/bin/dmzctl`, `/usr/bin/dmz-vpn`, `/usr/bin/dmz-ha-guard`) must exist (16-paths).

## 12.13 Check mode and tags

**R-APPLY-45** (built; TestCheck_RAPPLY45_AUnitThePlanInstallsIsNotMissing, TestCheck_RAPPLY45_Report125_AnInstanceOfATemplateThePlanInstalls, TestCheck_RAPPLY49_UninstalledServiceIsNotAFailure, report-46, report-89, report-125) `--check --diff` shall change nothing on the host and report what
would change (with a content diff, except for `has_secret` files). In check mode: render, secret checks, `pacman -T`, the conflict check, the
virtual-link computation (including the management block) and the link reads run; file installs, unit enable/start/stop and stale removal
report without acting (a unit whose file this apply installs counts as present, not yet enabled or running: report-46; so does a unit that is not found while the check reports packages it would install, because the package brings the unit: report-89, which is what lets the daemon's apply, whose plan is a check run, start on a bare box; with nothing to install a missing unit is still an error); `validate` commands do not run; skipped entirely: the hold load, link deletion and `.netdev` removal, the link wait,
try-restart, renames, the preflight failure, key generation, the console key, freeing port 53, `ipv6.sh`, and command handlers.
With `dns_enabled`, `/etc/resolv.conf` is left alone in check mode.

**R-APPLY-46** (built; TestApplyTags_RAPPLY46_UnknownRefusedPartialNotRecorded; Q-CLI-24) `--tags` selects steps by the Tags column of R-APPLY-11; steps tagged `always` (vars, render with the secret checks,
runtime directories, component `other`, stale removal of every component, the final flush) run with any selection. Valid tags:
`network`, `firewall`, `dhcp`, `dns`, `time`, `bird`, `vpn`, `ha`, `packages`, `tools`; an unknown tag is refused before anything is done, naming the valid ones. With a selection, packages and tools are skipped unless named.
The link preflight runs for every component tag except `bird`. A `--tags` apply is not recorded as the applied configuration (R-CLI-61) and takes no last-good restore point (R-CLI-55): it says so, and the next full apply records. The one exception is `dmzctl vpn key`, whose edit touches only the vpn component.

**R-APPLY-47** (built; was SPEC 6 item 6) A second apply with an
unchanged config and an unchanged system shall change nothing and report zero changes: files compare equal, no handler is notified, the hold
is not loaded (the table exists), links are not dropped, keys and the console key exist, `ha.maint` exists, port 53 is free.

## 12.14 Summary of what the apply never does (as built)

No staging of the whole plan before the first write; no rollback inside the engine (the daemon path rolls back, R-APPLY-52, R-APPLY-53); no reload for a removed file (R-APPLY-42); no restart of `systemd-modules-load`
(`/etc/modules-load.d/dmz.conf` has no handler; the modules load at boot or when nft or wg needs them); no ordering between the two nodes of an
HA pair; no removal of tools, of the resolved drop-in, of `/etc/bird.conf.dmz-orig`, or of `/etc/systemd/system/dmz-vpn@.service` (not owned).

## 12.15 dmzd additions

From ../PLATFORM-SPEC.md section 5. "A8" there names the rig harness's own dead-man timer (`rig-deadman`).

**R-APPLY-48** (built; earlier status: decided; not built; Q-CORE-3) For the parity milestone dmzd shall write the same systemd-networkd files (03-network) and apply them as
Part A does (`networkctl reload`, R-APPLY-15 to 21); netlink is used only to read observed state.

**R-APPLY-49** (built, gap; TestCheck_RAPPLY49_UninstalledServiceIsNotAFailure, TestApply_RAPPLY49_PlainApplyGoesThroughTheDaemon, TestEdit_RAPPLY49_AnEditGoesThroughTheDaemonAndIsSavedOnConfirm, TestEditWith_RAPPLY49_ALiveEditGoesThroughTheDaemon, TestConfirm_RAPPLY53_ConfirmsThePendingApply, TestConfirmIsTheLocalCommand_RAPPLY53, TestApply_RAPPLY49_ASilentSocketIsARefusalNotAnInProcessApply; Q-APPLY-10) Every change shall go through validate, plan, apply, confirm, in every client. Validate is R-APPLY-4. With the daemon running, `dmzctl apply`, `dmzctl edit` and every command that edits `gateway.yml` (`addr`, `dhcp reserve`, `fw`, `monitor --persist`, `dns override`, `vpn` edits) send the document to it and wait for `dmzctl confirm` (`--confirm-now`, `$DMZ_CONFIRM_NOW` confirms at once, `--window MIN` sets the rollback window); an edit is written by the daemon when it is confirmed. The daemon is running when its socket file exists: a socket that does not answer is tried for 5 seconds and is then a refusal that names the socket and the remedy, never an in-process apply (report-103). Rig block AP (`tests/rig/suite_a.py`, passed on hosta and hostc in run 222) covers the daemon path: confirm at once, pending, confirm, rollback at the end of the window. Gap, by decision: the in-process engine remains for `--check`, `--tags`, `-e` or `$DMZ_APPLY_VARS`, `--force-network`, a scratch root, a config file other than the daemon's, `host`, `vpn key`, `--no-apply`, `dmz-setup`, `secret migrate` and a box without the daemon; it takes the apply lock (R-APPLY-54) and refuses under a pending apply (R-APPLY-56).

**R-APPLY-50** (built; TestBlockedPlanShowsTheCut_RAPPLY50, TestPlanHash_RAPPLY51) Plan: a structured diff of desired against observed state, per module, with a derived list of effects in plain
words (addresses removed, rules that open or close a port, sessions that would be cut, peers affected). Making a plan changes nothing
(`POST /v1/plan`). At parity the diff contains at least every action Part A would take for the same input and host: files installed, changed
(with diff, secrets masked) or removed, handlers that would run, services enabled, disabled, started or stopped, virtual links dropped (with the
R-APPLY-15 reason and the R-APPLY-16 block), packages to install.

**R-APPLY-51** (built; TestPlanHash_RAPPLY51, TestStalePlanRefused_RAPPLY51, TestRenderedDigest_RAPPLY51_StableOnAPairedNode) Plans are content-addressed: apply refuses a plan whose base state changed since the plan was made. The same document on the same host shall give the same hash (until 2.0.36 the address of a pointer in the apply extras went into it on a paired node, so every hash-guarded apply there was refused as stale; found by the local bed, V20).

**R-APPLY-52** (built; TestApplyConfirm_RAPPLY52_53, TestFailedApplyRollsBack_RAPPLY52, TestRollbackUnitStates_RAPPLY52; Q-APPLY-2, Q-DNS-9) Apply (`POST /v1/apply`) applies a plan with the semantics of Part A and arms a rollback (dead-man) timer; the
pre-apply state is snapshotted first. Diagnostics of a failure are collected before a rollback.

**R-APPLY-53** (built; TestApplyConfirm_RAPPLY52_53, TestRollbackOnTimeout_RAPPLY53, TestRollbackOnTimeout_RAPPLY53_FirstApplyRemovesTheTable, TestBootRecovery_RAPPLY53_MissingFileIsNotFatal, TestRollback_RAPPLY53_ServiceOfAPackageTheApplyBrought, TestRollback_RAPPLY53_Report123_StoppedServiceIsNotRestarted, TestRollbackOnTimeout_RAPPLY53_RemovesUnusedNICFilesAndAddresses, TestRollback_RAPPLY53_SaysWhatIsPending; report-87, report-88, report-90; Q-APPLY-3) Confirm (`POST /v1/confirm`) cancels the timer. When the timer expires unconfirmed, dmzd rolls back to the snapshot. The kernel ruleset is part of the snapshot: when the snapshot had no `/etc/nftables.conf` (the first apply), the rollback runs `nft delete table inet dmz`, so the ruleset of the rolled-back apply does not keep filtering; with the file it reloads it. A handler is not run for a file the rollback removed (`reload sysctl` after `/etc/sysctl.d/90-dmz.conf` is gone). A handler that fails during the rollback at boot (RecoverAtBoot) is reported on the daemon's output and does not stop `dmzd serve`: the apply state is already cleared, and a daemon that exits only restarts into the same state. **The files and addresses the apply added.** A file of the unused-NIC glob (`/etc/systemd/network/05-dmz-unused-*.network`, R-NET-13) that the snapshot does not hold did not exist before the apply (the engine adds it to its plan after the snapshot) and is removed; and, because networkd keeps the address of a link whose `.network` file went away, the rollback runs `ip addr del` for each static `Address=` of a removed `.network` file whose `[Match]` names exactly one link by `Name=` (no flush of a link; none for an address that a `.network` file still on disk gives, such as the owner's own static WAN address, which the bed showed would cut the node off; none for a MAC or pattern match), after `networkctl reload`. A unit that the box did not have before the apply (its package came with it: kea, dnsdist, bird, ...) is put back as not enabled and not running, and the handlers that restart it are not run (its configuration is gone, so the restart fails: the bed's boot rollback of a daemon apply of `lan.dhcp`). A handler of a dmzd unit (`restart dmz-nic-tune`, `restart dmz-dnsnames`, ...) is not run when the rollback removed that unit's file. **Honest progress.** The log says `rolling back: <reason>`, then that a new apply is refused until the line `rolled back` (or `rolled back, with errors: ...`) follows; the rollback takes about a minute on a node whose services are put back (rig-fed-1a, report-90). An apply refused while the rollback runs (the lock is held, or the confirm window is past) is a `PendingError` that says the apply is rolling back, not that a confirm is awaited (the API's 409 carries the same text); `dmzctl apply` in-process says so from the record's deadline (R-APPLY-56).

**R-APPLY-54** (built; TestApply_RAPPLY54_TwoConcurrentAppliesOneWins, TestApply_RAPPLY54_TheLockExcludesEngineAndManager; report-06) **One apply at a time.** An apply and a rollback shall hold the exclusive `flock` on `/run/dmz/apply.lock` for their whole run, in the daemon's Manager and in the engine of an in-process run alike (the CLI), so that they exclude each other. An apply that finds the lock held is refused with `another apply is running (the apply lock is held); wait for it` (`BusyError`) and changes nothing; the Manager takes the lock before its pending check, so of two concurrent applies exactly one runs and the other gets `BusyError` or, once the first waits for its confirm, `PendingError`. A rollback (timer or boot) waits for the lock. A check run (`--check`) changes nothing and takes no lock.

**R-APPLY-55** (built; TestOSFSWriteDurable_RAPPLY55, TestPersist_RAPPLY55_AFailedWriteLeavesNoPendingWithoutItsSnapshot, TestRecoverAtBoot_RAPPLY55_CorruptStateBlocksApplyNotTheDaemon; report-06) **Durable apply state.** `snapshot.json` and `pending.json` shall be written as temp file in the same directory, fsync, rename, fsync of the directory (`FS.WriteDurable`), the snapshot first; a failed write refuses the apply before the engine runs. A pending record or snapshot that is missing or does not parse at boot shall not stop dmzd: it is logged, `Manager.Apply` is refused with `BlockedError` (HTTP 409), `GET /v1/status` carries `apply_blocked`, the metric `dmz_apply_state_corrupt` is 1 and the alert AL-APPLY-2 (critical) is raised. An operator clears it by removing `pending.json` and `snapshot.json` in `/var/lib/dmz/apply` and restarting dmzd.

**R-APPLY-56** (built; TestApply_RAPPLY56_TheCLIRefusesUnderAPendingApply; report-06; Q-APPLY-1 (4)) **No in-process apply under a pending one.** `dmzctl apply` (and `edit`, `host`, `vpn key`, which call it), except with `--check`, shall refuse with `an apply is waiting for its confirm (<id>); confirm it, or wait for the rollback` (exit 1, nothing written, no command run) while `/var/lib/dmz/apply/pending.json` exists below the root, an unreadable record included (`<id>` is `unreadable`; when the record's deadline has passed the text says the confirm window ended and the rollback is running, report-90), because the rollback of that apply would overwrite the change.

**R-APPLY-57** (built, gap; TestImpact_RAPPLY57; Q-APPLY-12) Impact class. The plan (`POST /v1/plan`, field `impact`) shall carry the worst class of any action in it: `none` (files written, nothing reads them now), `control-plane` (a daemon reloads or restarts, no packet in flight is affected), `flows` (some existing flows may break: ruleset, networkd, sysctl, conntrackd, bird, VPN namespaces, a stopped or disabled unit, a deleted link) or `role` (the node may change its HA role: keepalived, the HA guard). A handler the table does not know counts as `flows`; a test checks that every handler of R-APPLY-6 has a class. The classes are provisional and are hardened on real cases (Q-APPLY-12). Gaps: the class is one field on the plan, not yet one per action; `dmzctl apply` and the confirm prompt do not print it yet; a class for a change that may drop the management session is left until a real case defines it (R-APPLY-16 blocks the known ones).

**R-APPLY-60** (built; TestShaping_RAPPLY60_HandlerRunsTheScript, TestShaping_RAPPLY60_RemovedKeyRemovesTheShaper; Q-NET-5) **The shaping handler and its removal.** The handler `apply shaping` (impact `flows`) runs `/usr/lib/dmz/shaping.sh reapply`, which shapes on a node without HA and, under HA, only when `/run/dmz/ha.state` says MASTER (R-HA-40); the script file notifies it. The shaping files are owned only in a document that sets `wan.shaping` (so no golden of a document without it changes), but the engine always treats `/usr/lib/dmz/shaping.sh`, `/etc/systemd/system/dmz-shaping.service` and `/etc/systemd/system/dmz-shaping-sample.*` as stale-removable: when `wan.shaping` leaves the document, the units are stopped and disabled as for any removed unit, `shaping.sh down` runs before the script is removed (the qdiscs and the IFB device go), and `daemon-reload` follows.

**R-APPLY-61** (built; TestNetworkdKeys_RAPPLY61_ApplyCorrectsAccessEveryTime, TestNetworkdKeys_RAPPLY61_NoOwnerWithoutTheGroup, TestSecretDirs_RSEC41_HADirTraversableByNetworkd; report-80) **networkd can read the overlay keys, after every apply.** systemd-networkd runs as the user `systemd-network` and reads the WireGuard private key of the HA overlay (`/etc/dmz/ha/wgha0.key`, R-SW-43) and of the admin overlay (`/etc/dmz/admin/overlay.key`, one key for every path, R-OVL-2). Every apply that is not a check, with the HA overlay active or with admin overlay paths, shall put the key directory at 0750 root:systemd-network and each existing key at 0640 root:systemd-network, whether or not the key's bytes changed (the owner only with `dmz_set_owner` and when the host has the group), and report one change line per correction ("corrected the mode of the key directory /etc/dmz/ha from 0700 to 0750 ..."); nothing is reported when nothing was wrong. A key that is a symbolic link is left alone. Only those paths are touched: the other secret files in `/etc/dmz/ha` stay 0600 root (R-SEC-41). The apply is the second line of defence: the package states the directory's mode in its tmpfiles line, which systemd applies at every boot before networkd starts (R-SEC-41), and `dmzctl doctor` reports a key networkd cannot read (R-DOC-10).

**R-APPLY-62** (built, gap; TestSysctlLater_RAPPLY62_SharedWanStandbyCheckAgreesWithApply; Q-CFG-4, report-83) **The shared WAN's keys on the standby.** The per-interface sysctl keys of a link that does not exist when the apply starts are written once more after the links are up (Q-CFG-4), and `apply --check` predicts that write ("would write the per-interface keys of the new links"). The shared WAN link of a pair (`ha.wan.shared`), absent on the node that stands by because the peer holds the WAN, is not such a link: the apply never creates it. When it is absent, neither the check nor the apply shall predict or write its keys, so a check and the apply after it agree (both report no change for it); the apply's sysctl notes say once "the per-interface keys of <wan> (<n>) are not written: the link is absent on this node, the peer holds the shared WAN". The keys are set when the guard creates the link at a pivot: `wan.sh` writes `arp_ignore`, `arp_announce`, `arp_filter` and `disable_ipv6` itself before the link is up, and udev's `systemd-sysctl --prefix=/net/ipv4/conf/<wan> ...` (systemd's `99-systemd.rules`, on every new network device) applies the rest of `/etc/sysctl.d/90-dmz.conf`. Gap: that udev rule runs asynchronously, so a key of `sysctl:` for the WAN other than those four may be applied a moment after the link is up; no test or rig block checks it.

**R-APPLY-63** (built; TestUnsetSecrets_RAPPLY63_WarnNeverFail, TestUnsetSecrets_RAPPLY63_HASecretsSayHAIsHeld, TestSecret_RAPPLY10_MissingHoldsHAOnly; [Q-WEB-12](../decision/Q-WEB-12.md) point 7, owner 2026-12-04: "All referenced secrets should be expected. They may be left as errors by the admin
for later input"; owner 2026-12-06: "we should leave it as a warning for at least a few versions. We need to see this in the hands of real admins") **Every referenced secret must be set; a warning for now.** An apply (in-process, through the daemon, an edit, a sync) checks every secret file the
document references (`secretfiles.Needed`, carried in `Extras.Secrets`): one that is missing, empty or unreadable is a **warning** in the report's non-fatal list (printed by `dmzctl apply`, returned by the API), never a failure, until the owner turns it into one; naming the key, the path and the command that sets it (`dmzctl
secret set PATH`, or `dmzctl secret generate PATH --kind K` for a generated kind). `dmzctl apply --check`, the validator and the doctor list them without failing, so
the admin can leave them for later. The two HA files (`ha.auth_pass_file`, `ha.sync_key_file`) are the exception in wording: without them HA is held (R-APPLY-10), and their warning says so and names `dmzctl ha peer recover` (TestUnsetSecrets_RAPPLY63_HASecretsSayHAIsHeld; field, 2026-12-08).

**R-APPLY-64** (built; TestPackages_RAPPLY64_DaemonInstallsNone, TestApply_RAPPLY49_PlainApplyGoesThroughTheDaemon; Q-FED-8) **The daemon installs no package.** An apply through the daemon (`dmzd serve`: the socket, the API, Terraform, webbs) runs with package management off. `dmzctl apply` first installs, in the admin's own session, the packages the plan needs that are missing (the package step of R-APPLY-3, with its output), then hands the apply to the daemon. An apply that reaches the daemon from any other client and needs a missing package is refused before anything changes, naming the packages and `dmzctl apply` (or the distribution's install command) as the way to install them. On every OS family. The reason is the confined domain `dmzd_t` (Q-FED-8): a daemon that runs the package manager needs the package manager's nearly unconfined domain.

**R-APPLY-65** (built; TestUpgrade_RAPPLY65_EveryPackageRestartsARunningDaemon; report-162; owner, 2026-12-19: "we should fix debian, we don't want upgrades to leave outdated daemons runnning.") **An upgrade restarts a running daemon.** An upgrade of the `dmzd` package shall, on every family, reload systemd and then `systemctl try-restart dmzd.service`, so that the daemon runs the binary just installed and never an older one beside a newer `dmzctl`: the Arch `post_upgrade`, the RPM `%post` when `$1` is 2 or more, and the Debian `postinst configure` when it is given the version configured before. A daemon that is stopped stays stopped, and a first install starts nothing. A restart leaves the loaded ruleset as it is, and a pending apply survives it (R-APPLY-55).

**R-APPLY-66** (built, gap; TestForeignVLANs_RAPPLY66_Report180, TestForeignVLANs_RAPPLY66_TheSessionMovesOrIsBlocked, TestPlannedAddrs_RAPPLY66; local bed V34; report-180) **A foreign VLAN in the way of a planned one.** With manage services, in the step of R-APPLY-15, the apply shall also drop every live VLAN device that is not a candidate of R-APPLY-15 (dmzd neither made nor plans it) and that has the id of a planned VLAN on that VLAN's parent. The kernel allows one VLAN id per parent, so networkd could not make the planned one while it exists: an OS install that put its networks on VLANs of one NIC (Arch's own networkd files, `eth0.421`) leaves exactly that before a takeover. The planned parent is a link name; the live parent matches it by that name, by the ethernet link's `match.name`, or by the live NIC with the link's MAC (the takeover renames the NIC later). The reason reads `VLAN <id> on <parent> is not dmzd's; <planned> takes that VLAN`. These drops come first and are deleted as R-APPLY-15's. A drop that is the management device (R-APPLY-16) is blocked as there, **unless** the plan's networkd files give the planned VLAN that takes its id the session's own local address (`prefsrc` of the route to the client): then the session moves (same parent, same MAC, same address), the drop goes ahead and its reason adds `, with the address of your session (<address>)`. Gap: a foreign bond or bridge in the way, and a foreign networkd `.network` file that matches a claimed NIC and sorts before dmzd's, are not handled.
