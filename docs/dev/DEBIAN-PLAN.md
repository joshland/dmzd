# dmzd on Debian 13: findings and plan

Status: plan, 2026-12-15. Nothing in dmzd is built for Debian yet. It carries out [Q-PKG-9](../decision/Q-PKG-9.md) (decided 2026-12-15: 1A Debian 13
amd64, 2A dnsdist forward-only DNS for now, 3A an AppArmor profile in complain mode then enforce, 4A daemon `.deb`s in `dmzd-testing`, 5A `ha add`
by hand). The facts below were checked on the local bed (`base-debian.qcow2`, Debian 13 cloud image, guest `pkd`) on 2026-12-15 with the packages
installed from deb.debian.org, and on the rig-deb nodes by inventory runs 1724 and 1725 ([RIG-NETWORK](../ci/RIG-NETWORK.md)). The Fedora path
([FEDORA-PLAN](FEDORA-PLAN.md)) is the model: the family table of R-APPLY-3 (`internal/distro`) grows a third row.

## 1. Packages on Debian 13 (candidate versions, 2026-12-15)

| Plan name (Arch) | Debian package | Version | Note |
|---|---|---|---|
| systemd (with networkd) | systemd | 257.13 | `/usr/lib/systemd/systemd-networkd` is in `systemd`: no separate package (`Networkd` empty, as on Arch) |
| iproute2, nftables, ethtool, util-linux, chrony, bash-completion, openssl, traceroute, radvd, keepalived, wireguard-tools | same names | | |
| conntrack-tools | conntrack, conntrackd | 1.4.8 | two packages, as `deps.tsv` says |
| procps-ng | procps | | |
| inetutils (hostname) | hostname | 3.25 | |
| kea | kea-dhcp4-server | **2.6.3** | Arch has Kea 3.2: see section 2 |
| dnsdist | dnsdist | 2.1.4 | the same as Arch; the golden `gateway-dns` file passes `dnsdist --check-config` |
| knot-resolver | (not used) | 5.7.5 | 2A: no Knot Resolver on Debian (`DnsForwardOnly`, R-DNS-31) |
| iputils | iputils-ping, iputils-arping | | |
| dhcpcd | dhcpcd-base | 10.1.0 | the client only; `deps.tsv`'s `dhcpcd-base?` is right |
| bird | bird2 | **2.17.6** | Arch has BIRD 3.4; the golden `gateway-bird-ha` main file passes `bird -p` with BIRD 2.17 |
| strongswan | strongswan-swanctl, charon-systemd | 6.0.1 | swanctl in `/etc/swanctl`, `strongswan.d` in `/etc`: as Arch |
| python-yaml | python3-yaml | | |

## 2. Where Debian differs from Arch (and Fedora)

| What | Arch | Debian 13 | Change in dmzd |
|---|---|---|---|
| Kea unit | `kea-dhcp4.service` | `kea-dhcp4-server.service` (no alias) | **A unit map in the family**: `handlers.go`, `manager.go`, `overlay.go` name `kea-dhcp4.service` directly today |
| Kea control socket key | `control-sockets` (a list, Kea 3) | Kea 2.6 refuses it ("unexpected keyword"); wants `control-socket` (one map) | **A Kea 2.6 form of the renderer** by family. With only that change all 23 golden Kea files pass `kea-dhcp4 -t` on Kea 2.6.3 (dummy interfaces), with the same two multi-threading warnings as on Arch. The control socket stays `/run/kea/kea4-ctrl-socket` (accepted; the AppArmor profile allows `/run/kea/kea4-ctrl-socket`) |
| Kea group | `kea` | `_kea`; `/etc/kea` is `_kea:_kea 0750` | the owner of `kea-dhcp4.conf` by family |
| `kea-dhcp4 -t` as root | works | **refused**: the enforcing AppArmor profile `kea-dhcp4` takes `dac_override` away, so root cannot enter `/etc/kea`. Works as `runuser -u _kea -- kea-dhcp4 -t FILE` | the validator by family |
| Kea run_script (lease names, R-DNSN-13) | `/usr/share/kea/scripts/kea-leaselink` | Debian's `kea-dhcp4` profile has no exec rule: Kea could not start the hook | a local profile line in `/etc/apparmor.d/local/usr.sbin.kea-dhcp4` (section 3) |
| Kea hook libraries | `/usr/lib/kea/hooks` | `/usr/lib/x86_64-linux-gnu/kea/hooks` | none: dmzd names them without a path (`libdhcp_ha.so`) and Kea finds them |
| chrony unit | `chronyd.service` | `chrony.service`, alias `chronyd.service` | the alias works for `systemctl restart`; the drop-in `chronyd.service.d` is read through the alias (check on the bed) |
| chrony main file | `/etc/chrony.conf` | **`/etc/chrony/chrony.conf`** (`chronyd -p`); `/etc/chrony.conf` is not read | the path by family |
| chrony sources directory | `/run/dmz/chrony-sources.d` | the enforcing `usr.sbin.chronyd` profile reads only `/run/chrony/` and `/run/chrony-dhcp/` | a local profile line, or the directory under `/run/chrony/` on Debian |
| BIRD main file | `/etc/bird.conf` (dmzd links it) | `/etc/bird/bird.conf`; BIRD runs as user `bird` (`/etc/bird/envvars`); control socket `/run/bird/bird.ctl` | the main-file path and the socket by family; dmzd's files under `/etc/bird` must be readable by `bird` |
| dnsdist file | `/etc/dnsdist.conf` | `/etc/dnsdist/dnsdist.conf`, `root:_dnsdist 0640`; the unit runs `dnsdist --check-config` itself | `DnsdistConf` as Fedora |
| Knot Resolver | 6 | 5.7.5 | 2A: `DnsForwardOnly: true`, as Fedora |
| nftables | `/etc/nftables.conf` | `/etc/nftables.conf` | none |
| Daemons at install | not started | **started and enabled by `apt-get install`** | dmzd's package step must stop and disable what it installs, as `tools/ci-setup.sh` does with `policy-rc.d` |
| Package manager | pacman | `dpkg-query -W` / `apt-get install -y` (`DEBIAN_FRONTEND=noninteractive`) | the `PackageManager` row |
| Network on the cloud image | networkd | **netplan** writes networkd files in `/run/systemd/network`; cloud-init; systemd-resolved installed | the takeover must hand netplan's files over (and stop cloud-init re-asserting them) |
| Network on the rig-deb nodes | | dhcpcd (it wrote `/etc/resolv.conf`); systemd-networkd not running | the takeover from dhcpcd (and ifupdown, if present: to check on a node) |

## 3. AppArmor (3A)

Debian 13 loads 111 profiles, 11 enforcing. Of the daemons dmzd drives, `kea-dhcp4`, `kea-lfc`, `chronyd`, `charon-systemd` and `swanctl` have
enforcing profiles; dnsdist, keepalived, conntrackd, radvd, bird and dhcpcd have none. So there are two pieces of AppArmor work:

1. **The distribution's profiles must allow what dmzd renders**: the Kea run_script hook (exec of `/usr/share/kea/scripts/kea-leaselink`), the chrony
   sources directory, and whatever the bed shows for strongSwan. The way the profiles invite it is a line in `/etc/apparmor.d/local/<profile>`
   (each profile includes its local file), owned by dmzd's package, then `apparmor_parser -r`.
2. **dmzd's own profile** (`dmzd-apparmor`, Q-PKG-9 3A): complain mode first, enforce after a single node and a pair pass with it, as SELinux
   went on Fedora (R-SEC-49).

## 4. Ordered work list

1. The `Debian` family row: ID `debian`, `OSFamily` `Debian`, the apt `PackageManager`, the name map (section 1), `DnsdistConf`, `DnsForwardOnly`,
   and the new per-family values of section 2 (Kea unit, group, validator, socket form; chrony path; BIRD paths). R-APPLY-3 and its test table.
2. The Kea 2.6 renderer form, with goldens produced by the harness for a Debian model, and the requirement in `docs/spec/dhcp.md`.
3. The package step: stop and disable what apt starts.
4. `host check` and the takeover on Debian: netplan, cloud-init, dhcpcd, ifupdown.
5. The AppArmor local lines (section 3, 1); then the dmzd profile in complain mode.
6. The daemon `.deb`s in `dmzd-testing`, built in `debian:trixie`; `debian-testing` and `debian-install` CI; INSTALL-OTHER.md.
7. A single node on the local bed (Debian 13 image), then rig-deb-a alone, then the pair.

## 5. State (2026-12-15, 2.1.94)

Items 1 to 5 (the dmzd profile aside) are built; item 7 has passed on the local bed for a single node. What the bed (Debian 13 cloud image, `tests/vm`) found
beyond sections 1 to 3, each fixed in 2.1.94:

- **`/usr/sbin` is not `/usr/bin`.** `nft`, `ethtool`, `conntrack`, `conntrackd`, `dhcpcd`, `ip` and `keepalived` are in `/usr/sbin`; every rendered absolute path
  goes through the family (`Family.Sbin`), so Arch's goldens are unchanged.
- **Kea 2.6 refuses `control-sockets`** (the list): Debian gets the single `control-socket` map. The check runs as `_kea` (`runuser`), because the AppArmor
  profile takes root's `dac_override` away and `/etc/kea` is `_kea:_kea 0750`.
- **An alias must stay enabled.** The apt step disabled what apt enabled; `systemctl disable chrony` also removes the alias `chronyd.service`, and the apply's
  enable and daemon-reload while chrony ran then made systemd start it a second time (cloud-init-network.service names the alias), which failed. A unit with
  an alias is left enabled.
- **Netplan names the NICs back.** Netplan's generator writes `/run/udev/rules.d/99-netplan-*.rules` (`NAME=`) after dmzd's .link file, and cloud-init writes
  the YAML at every boot: after a reboot the WAN kept its old name and netplan's DHCP. The takeover moves the YAML aside and turns cloud-init's network stage
  off; the rollback puts both back (R-CLI-68).
- **ifupdown** (`networking.service`, rig-deb) is disabled, never stopped: its stop runs `ifdown -a` (R-CLI-68).
- **Installing chrony removes systemd-timesyncd.** A rollback keeps chrony in that case (no time client otherwise) and stops Kea and dnsdist when they were not
  there before (R-CLI-52).
- **The ctl commands read the family**: `dmzctl status` listed `kea-dhcp4.service` and `knot-resolver.service` until the status, selftest and ctlnet loaders
  attached it.

Bed result: adopt, takeover with `--rename-links`, confirm, a LAN client's lease from Kea, DNS through dnsdist (forward-only, R-DNS-31), chrony serving,
no AppArmor denial, an apply with no change, a reboot that comes back managed, and a rollback that brings netplan, resolved and DHCP back.

**rig-deb-a alone**: `.forgejo/workflows/rig-deb-a-stage.yml` (script `tests/rig/deb_stage.py`, phases probe, install, proof, stage1, post; one per dispatch). rig-deb is static ifupdown on `ens18` (inventory run 1730), so the stage keeps the NIC names and arms an external dead-man beside the takeover's. Rehearsed on the bed with a guest set up the same way (install from dmzd-testing, takeover and rollback, takeover and confirm, post).

**rig-deb-a results (2.1.97, 2026-12-16)**: probe 1746, install 1747, proof 1748 (takeover, rollback), stage1 1749 (takeover and confirm passed; the job's log was lost to INV-9), post 1757 (units, masked ifupdown, status, chrony, doctor, DNS), reset 1758 (the rollback after a confirm: report-139's rig proof), probe 1759. Found on the way: report-138 (a declared MTU reaches the NIC at the next boot; Q-LINK-4), report-139 (rollback and allow-hotplug), INV-9.

Open: enforce mode of the dmzd AppArmor profile, `dmz-vector` (no vector package in Debian), the ifupdown takeover on rig-deb
(DHCP clients that ifupdown started), and the pair.
