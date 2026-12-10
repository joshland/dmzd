# dmzd on Fedora: feasibility and plan

Status: proposal, 2026-12-01. Nothing here is built. It answers the owner's request for `rig-fedora` (nodes `rig-fedora-isp`, `rig-fedora-cli`,
`rig-fedora-1a`, `rig-fedora-1b`; `ens18` the common network 10.77.9.x, `ens19` isonet3, `ens20` isomesh on 1a and 1b): "for testing dmzd on
fedora linux. We'll need to find out what we can do to test and deploy it." Decided history: [Q-PKG-1](../decision/Q-PKG-1.md) (Arch only
until a later phase; container builds in the order Fedora, Ubuntu, Debian, CentOS). Package names were checked on packages.fedoraproject.org on
2026-12-01 (src.fedoraproject.org refused automated fetches); anything not checked is marked UNVERIFIED. Nothing was run on a rig.

## 0. Summary

1. **The binaries are portable; the apply engine is not.** Static Go binaries run on Fedora as they are. What stops dmzd is a hard platform gate and
   one package manager: `osFamily` (`internal/cli/core.go:203`, R-APPLY-3) refuses anything but Arch, `Engine.packages` runs `pacman -T/-S`
   (`internal/apply/engine.go:325-355`), and `dmzctl host check` says "dmzd supports Arch Linux only" (`internal/ctl/host/host.go:86`).
2. **Unit names, config paths and rendered file locations are mostly the same on Fedora** (section 2). The real gaps are: the package manager and
   package-name map, Knot Resolver (Fedora 43 ships 5.7.6, dmzd needs 6), SELinux, and NetworkManager being the Fedora default.
3. **A package exists on paper already**: `packaging/rpm/dmzd.spec` and `packaging/docker/Dockerfile.fedora` build the dmzd, dmzd-tools, dmzd-webbs and
   dmzd-features rpms from `deps.tsv`; the release matrix lists `fedora` (`.forgejo/workflows/release.yml:105`). Per `docs/dev/NEXT-RELEASE.md:47` those
   container jobs failed on `zig not found`; the Dockerfile has since gained a pinned Zig 0.17.1 tarball, so the build must be re-run before it is trusted.
4. **Cheapest start** (section 3.2): put the CI-built static tarball (`dmzd_build.py` already makes one) on a node with `install`, the Kea hook beside
   it, the dnf packages by hand. No code change; the owner gets a node to run `dmzctl host check`, `host takeover` and a plain apply with the
   package step off (`-e dmz_manage_packages=false`).
5. **The rig cannot be pointed at Fedora unchanged**: about 10 suites and helpers call `pacman` directly (section 4.2). Stages 0 to 3 need none of them.

## 1. Runtime dependencies on Fedora 43

Sources: `packaging/deps.tsv` (columns arch / fedora), `packaging/arch/PKGBUILD` (`depends`, `optdepends`, `package_dmzd-features`), the `AddPackage`
calls in `internal/render/*.go` (the plan's package list, R-APPLY-43), unit names in `internal/apply/*.go`, `internal/ctl/host/*.go`,
`internal/render/vector.go`, `internal/metrics/units.go`. "Verified" means the name was found on packages.fedoraproject.org for Fedora 43 on 2026-12-01.

| Need (used by) | Arch name | Fedora 43 name | In Fedora | Notes |
|---|---|---|---|---|
| systemd, systemctl, networkctl, journalctl | systemd | systemd | yes (258.11, verified) | |
| systemd-networkd | in systemd | `systemd-networkd` (subpackage) | package verified; file list UNVERIFIED | Fedora split networkd out of `systemd`. `deps.tsv` lists only `systemd`: **a `systemd-networkd` row is needed**, else `systemd-networkd.service` is missing (`dmzd.service` `After=`, `internal/render/network.go:430` wait-online path) |
| systemd-resolved | in systemd | `systemd-resolved` (subpackage), UNVERIFIED | UNVERIFIED | dmzd disables it when dns is on (`internal/ctl/host/suppress.go:43`); a box without it passes |
| ip, ss | iproute2 | `iproute` | yes | `deps.tsv` already right |
| nft | nftables | nftables | yes | `nftables.service` exists; its default file differs (section 2) |
| wg | wireguard-tools | wireguard-tools | yes (verified) | |
| conntrack, conntrackd | conntrack-tools | conntrack-tools | yes (verified; no package named `conntrack`) | `conntrackd.service` shipped by it: UNVERIFIED |
| ethtool, sysctl, runuser/nsenter, bash-completion, chrony | ethtool procps-ng util-linux bash-completion chrony | same names | core packages, not searched individually (UNVERIFIED by search) | chrony unit `chronyd.service`, config `/etc/chrony.conf`, as on Arch |
| Kea DHCPv4 (`lan.dhcp`) | kea | `kea` (3.0.5, verified), `kea-hooks`, `kea-libs` | yes | unit name UNVERIFIED (code uses `kea-dhcp4.service`); config `/etc/kea/kea-dhcp4.conf`; whether `libdhcp_run_script` is in `kea-hooks` UNVERIFIED, so the features set should include it |
| dnsdist (`lan.dns`) | dnsdist | dnsdist (2.0.9, verified) | yes | `dnsdist.service`; config path in section 2 |
| Knot Resolver (`lan.dns`) | knot-resolver | `knot-resolver` | not used on Fedora | Fedora 43 ships 5.7.6 (`kresd@N`), not 6. Decided (Q-FED-3, owner 2026-12-02): the Fedora DNS path is dnsdist forwarding only, no Knot (R-DNS-31, built); Knot Resolver 6 on Fedora returns later |
| keepalived (`ha`) | keepalived | keepalived | yes (verified) | |
| ping, arping (`ha`) | iputils | iputils | yes | |
| radvd (`ha` with ipv6) | radvd | radvd | yes (verified) | |
| dhcpcd (`ha.wan.shared`) | dhcpcd | dhcpcd | yes (verified) | `paths.DhcpcdBin = /usr/bin/dhcpcd` (`internal/paths/paths.go`); Fedora's file may be `/usr/sbin/dhcpcd` (bin and sbin are merged, so the path likely resolves; UNVERIFIED) |
| bird (BGP/OSPF) | bird | `bird` (3.4.0, verified) | yes | BIRD **3**; `deps.tsv` says `bird2` for Debian. dmzd validates with `bird -p`; check which BIRD major the goldens target |
| traceroute | traceroute | traceroute | yes | optional |
| openssl | openssl | openssl | yes | dnsdist console key |
| node exporter (`dmzd-prometheus`, R-API-15) | prometheus-node-exporter | `node-exporter` (1.13.1, verified) | yes | the drop-in `packaging/arch/node-exporter-dmzd.conf` targets Arch's `prometheus-node-exporter.service`; Fedora's unit name UNVERIFIED. A Fedora twin is needed; the API error text `internal/api/nodemetrics.go:82` names the Arch package |
| zig 0.17.x (hook build only) | tarball in CI | `zig` exists, **0.16** (`docs/dev/DEPS.md`) | wrong version | keep the tarball with sha256 check (`Dockerfile.fedora`); the hook is a runtime file, nodes need no zig |
| NetworkManager (must be off) | | NetworkManager | default on Fedora Server | section 2 |
| firewalld (must be off) | | firewalld | default on Fedora Server | already a `Competitor` (`internal/ctl/host/suppress.go:36`): stopped, disabled, masked on confirm |
| Go 1.27+ (build) | go | `golang` is older | not usable | official tarball in the container |
| python3 + PyYAML (suites) | python python-yaml | python3 python3-pyyaml | UNVERIFIED | |
| tcpdump, iperf3, bind-utils, hping3, nmap | | same names | UNVERIFIED | rig roles in `tools/ci-setup.sh` (`rig_dut`, `rig_client`) |
| SELinux tools | | `policycoreutils-python-utils`, `setools-console` | UNVERIFIED | section 2.1 |

## 2. Arch assumptions in the code and rendered files

| Assumption | Where | Fedora | Code change? |
|---|---|---|---|
| Only Arch is allowed | `internal/cli/core.go:203` `osFamily` (R-APPLY-3); `internal/ctl/host/host.go:86,187` `osIsArch` | `ID=fedora` | **Yes**: a distribution table (family, package manager, name map, unit overrides). Q-FED-1, because R-APPLY-3 says Arch only |
| Package install by `pacman -T` / `-S --needed --noconfirm` | `internal/apply/engine.go:325-355` (R-APPLY-43); the wanted list contains `python-yaml` (an Arch name) | `rpm -q` / `dnf -y install`; `python3-pyyaml` | **Yes**: a `PackageManager{Missing, Install}` and a name map from the plan's names; tests with the recording runner |
| `pacman -S` hints | `internal/ctl/host/host.go:114,199` (`pkgOf`), `internal/ctl/hapeer/link.go:320` | `dnf install` | Yes, cosmetic, same table |
| HA add: `pacman -Syu`, `pacman-key`, `/etc/pacman.conf`, "second node must run Arch" | `internal/ctl/haadd/facts.go:17-24,84,156-158`, `install.go:20-154` | dnf repo file, `rpm --import` | Yes, later (stage 3 sets the peer up by hand). A mixed-distribution pair must be refused |
| Storage metrics watch pacman's cache | `internal/metrics/units.go:167` | `/var/cache/libdnf5` or `/var/cache/dnf` | Small |
| Units in `/usr/lib/systemd/system`, `/etc/systemd/system` | `internal/apply/services.go:78`, `internal/paths` | same | No |
| networkd not installed or enabled | takeover "not active: the takeover starts it" (`host.go:99`) | `dnf install systemd-networkd` | **Yes**: a "unit not installed" FIX row and an install step in the takeover |
| NetworkManager active or enabled | `networkPrep` (R-APPLY-14), `host.go:90-96`, takeover steps (R-CLI-52), R-NET-11 | default on Fedora Server and Cloud, same unit name; profiles in `/etc/NetworkManager/system-connections`; cloud-init may re-assert them | Probably no (the takeover already handles NM); needs stage 1. R-NET-11's "the Arch vars file's" is stale prose (no such file in the code): fix when the spec is touched |
| firewalld tables | Competitor table | `inet firewalld` tables in the kernel | No code; check the takeover's "no leftover drop-policy table" check (`docs/install/INSTALL.md:150`) copes |
| `nftables.service` loads `/etc/nftables.conf` | `internal/paths/paths.go:22` (`NftConf`) | Fedora's unit loads `/etc/sysconfig/nftables.conf` (UNVERIFIED) | **Probably yes**: a drop-in or an include. Decide at stage 1 |
| resolved stub and `/etc/resolv.conf` | `internal/apply/secrets.go:56-97` (R-APPLY-40), `component.go:601`, `host/port53.go`, `host/before.go` | resolved with a stub symlink, as Arch | No |
| `/etc/bird.conf` link to `/etc/bird/dmz-bird.conf` | `internal/apply/component.go:562-591`, `options.go:173` | Fedora bird main file UNVERIFIED | Probably no |
| Config paths | `kea.go:17` `/etc/kea/kea-dhcp4.conf`; `dnsdist.go:18` `/etc/dnsdist.conf`; `knot.go:13` `/etc/knot-resolver/config.yaml`; `paths.ConntrackdConf` | dnsdist on Fedora may read `/etc/dnsdist/dnsdist.conf` (UNVERIFIED); others as Arch (UNVERIFIED) | dnsdist: probably yes (drop-in `--config`); check with `dnsdist --check-config` at stage 2 |
| Group `kea` | `internal/dnsnames/daemon.go:102` | UNVERIFIED | Look-up already tolerant |
| Group `systemd-network` for `/etc/dmz/ha` | `packaging/arch/dmzd.tmpfiles`; spec `%attr(0750,root,systemd-network)` | exists only with the networkd subpackage | Spec: `Requires(pre): systemd-networkd` |
| Kea hook path | `paths.KeaHookBinary /usr/share/kea/scripts/kea-leaselink` (Kea runs scripts only there) | UNVERIFIED on Fedora's build | Test at stage 2 |
| `/etc/dmz`, `/usr/lib/dmz`, `/run/dmz`, `/var/lib/dmz` | `paths.go`, tmpfiles | unchanged | No code; SELinux labels |
| `dmzd.service` hardening | `packaging/arch/dmzd.service` | works; `ProtectSystem` is unset so dnf may write `/usr` | No |
| motd and installer shell | `packaging/arch/dmz-motd.sh`, `installer-shell` | `/etc/profile.d` works; shell must be in `/etc/shells` | Check |
| Arch boot helpers | `tools/arch-grub-enable-tty.sh` etc. | `grubby --update-kernel=ALL --args=console=ttyS0` | Rig tooling only |
| KVM bed guest | `tests/vm/setup.sh` (pacman, archlinux-keyring) | Fedora Cloud image | section 4.1 |

### 2.1 SELinux

Fedora ships SELinux enforcing with the targeted policy. Nothing in dmzd's code or spec mentions SELinux, so everything below is a **hypothesis
to test**, not a finding. Learn what is denied in **permissive** mode first, then decide.

| Object | Likely label | Risk | Plan |
|---|---|---|---|
| `/usr/bin/dmzd`, `dmz-*` from an rpm | `bin_t`; the service runs `unconfined_service_t` (no policy for it) | low: unconfined services are not restricted. A binary copied from `/home` or `/tmp` keeps the wrong type and systemd cannot start it | `install`, then `restorecon -v` |
| files dmzd renders into other daemons' directories (`/etc/kea`, `/etc/dnsdist`, `/etc/keepalived`, `/etc/bird`, `/etc/knot-resolver`) | the directory's type if created in place; a file **moved** in from elsewhere keeps its old type | confined readers (`keepalived_t`, `chronyd_t`, kea, bird) could be denied | check how `internal/apply/env.go` writes (temp file in the same directory and rename inherits the type; verify) |
| `/etc/dmz/**` | `etc_t` | readers outside `/etc/dmz`: `systemd-networkd` reads `/etc/dmz/ha/wgha0.key` (R-SW-43) | AVC watch |
| scripts run by confined daemons: keepalived notify, `/usr/lib/dmz/ha/conntrackd-role.sh`, the guard helper | `lib_t`/`usr_t` | `keepalived_t` and conntrackd may not execute them | `semanage fcontext` to `bin_t`, or a small local module |
| unix sockets `/run/dmz/dnsnames.sock`, `ha-guard.sock` (Kea hook and tools connect) | `var_run_t`, owned by an unconfined service | `kea_t` connecting to it: denial expected | module from the evidence |
| Kea hook binary `/usr/share/kea/scripts/kea-leaselink` | `usr_t` | `kea` executing it through `run_script`: denial likely | fcontext, or `kea_exec_t` (UNVERIFIED) |
| `/run/kea/kea4-ctrl-socket`, `/var/lib/kea/kea-leases4.csv` | kea types | dmzd is unconfined: fine | none |
| nft, `ip`, `wg`, netlink, `/etc/systemd/network/*` | root, unconfined | none | none |

Strategy: (a) stages 0 to 3 with `setenforce 0`, `ausearch -m avc` shipped to Loki with the other rig logs (`tools/alloy-add.sh`); (b) a policy
(`fcontext` rules and booleans, in a `dmzd-selinux` subpackage or the dmzd `%post`) built **from the evidence, never guessed**, reviewed by the
owner; (c) from stage 4 on, enforcing, with "zero AVC denials" as a test line; (d) `dmzctl host check` gets an SELinux row (mode and AVC
count): a new requirement, no behaviour without one. Never ship unreviewed `audit2allow -M` output.

**2026-12-09:** dmzd gets a confined domain of its own, `dmzd_t` ([Q-FED-8](../decision/Q-FED-8.md)), instead of file contexts around an unconfined dmzd. Every phase of `rig-fed-1a-stage` prints its AVCs in the job log (`AVC` lines and `FD.SELINUX.<phase>.avc`: SKIP while permissive, FAIL when enforcing; `post` reads since the boot).

## 3. Packaging and the cheapest path to a node

### 3.1 Packages

Exists: `packaging/rpm/dmzd.spec` (subpackages `tools`, `webbs`, `features`; `%bcond_without hook`; `Requires` from `requires-core.inc` and
`requires-features.inc` written by `packaging/gen-metadata.py fedora`), `packaging/docker/Dockerfile.fedora` (`fedora:latest`, Go tarball, Zig 0.17.1
tarball with checksum, `rpmbuild --build-in-place`), `packaging/ci/build-tools-pkgs.sh` (dmzd-tools rpm, published to the Forgejo RPM registry
`dmzd-testing`; `docs/install/INSTALL-OTHER.md`). Missing for a Fedora **box**:

- the `Requires` come from the `fedora` column, so section 1 must be corrected in `packaging/deps.tsv` first (`systemd-networkd`, `kea-hooks`, Knot
  Resolver 6, BIRD 3 note); `packaging/deps_test.go` checks the file; then `tools/gen-deps.py` for `docs/dev/DEPENDENCIES.md`.
- `%attr(...,systemd-network)` needs `Requires(pre): systemd-networkd` or a `%pre` that creates the group.
- no `%post`/`%preun` (`%systemd_post`, `%systemd_preun`) twin of Arch's `dmzd.install`, nor of `dmzd-tools.install`.
- the console message, installer shell and `dmz-provision-resume.service` are in the Arch package only.
- missing twins: `dmzd-prometheus` (drop-in for Fedora's node exporter), `dmzd-all`, a keyring analogue (`rpm --import` of the repo key).
- build in `fedora:43`, not `latest` (the target and the build must match), on the Docker CI node (`packaging/ci/prepare-ci-node.sh`; `release.yml`
  matrix already has `distro: [fedora, ...]`); publish to the Forgejo RPM registry group `dmzd-testing` per push and a stable group at release;
  registry index signed as `docs/ci/RELEASING.md` describes (`repo_gpgcheck=1`, packages unsigned, `gpgcheck=0`, as `docs/install/INSTALL-OTHER.md`).
  Per-rpm signing: Q-FED-5. A daemon install test next to `tools-install` in `.forgejo/workflows/testing.yml`.
- Zig: keep the tarball build in the container; Fedora's 0.16 cannot build the hook.

### 3.2 Cheapest path before any package (works with today's code)

1. On each node, once (by hand; `tools/ci-setup.sh` knows only pacman):
   `dnf -y install nftables iproute wireguard-tools conntrack-tools ethtool procps-ng util-linux chrony bash-completion systemd-networkd iputils kea kea-hooks keepalived radvd dhcpcd bird dnsdist tcpdump iperf3 python3 python3-pyyaml git`
   (leave out `knot-resolver`; see Q-FED-3).
2. Binaries: `tests/rig/dmzd_build.py build` makes the static tarball on cliw (bin/*, the Kea hook, VERSION, COMMIT) and `coord.py` serves it as
   `/dmzd.tgz`; `dmzd_build.py fetch` unpacks and `install`s to `/usr/bin` and `/usr/share/kea/scripts`. It is plain file installation and should
   work on Fedora unchanged (UNVERIFIED: nobody has run it there). Then `restorecon -R /usr/bin /usr/share/kea/scripts`.
3. Unit and tmpfiles: `install -Dm644 packaging/arch/dmzd.service /usr/lib/systemd/system/`, `packaging/arch/dmzd.tmpfiles` to
   `/usr/lib/tmpfiles.d/dmzd.conf`, `systemd-tmpfiles --create`. These 10 lines could be `tools/fedora-install.sh` (a new file; the owner decides).
4. Apply with the engine's package step off, since it would call `pacman`: `dmzctl apply -e dmz_manage_packages=false` (variable in
   `internal/cli/core.go:75`). Until work item 4 lands, `host check` reports the platform as FIX: expected, and the platform gate (R-APPLY-3) may need
   a test-only override.
5. A reviewed variant: `rpmbuild` the existing spec on a node (or in the `fedora:43` container) and `dnf install ./*.rpm`.

## 4. Testing on Fedora

### 4.1 Local KVM bed (`tests/vm`)

`tests/vm/setup.sh` builds `base.qcow2` from the **Arch** cloud image with `dmzd-all` from the Arch registry; qemu itself is unpacked from Arch
packages, so the host stays Arch. A Fedora guest changes only the guest side: the Fedora Cloud Base qcow2 (checksum from fedoraproject.org), a
cloud-init seed installing `qemu-guest-agent` and the section 3.2 package set, the tarball or the rpm, `systemctl enable --now qemu-guest-agent`.
`tests/vm/flow.py` scenarios (V1 to V22) call guest shell and some Arch paths; a `DMZVM_DISTRO=fedora` switch is needed (size M). Run V1 (takeover) and
V2 (rollback) first: **the NM to networkd takeover and the first SELinux denials are tried here**, not on a rig node (CLAUDE.md, "The local KVM bed
first"). Bed limits (real NICs, HA) as in `tests/vm/README.md`.

### 4.2 Rig suites that assume Arch (`grep pacman tests/rig`)

| File | Use | Change |
|---|---|---|
| `tests/rig/dmzd_build.py` | build on cliw (Arch); `fetch` plain install | none for `fetch`; the build host stays cliw |
| `tests/rig/rigtime.py:72` | `pacman -S chrony` when missing | package-manager helper |
| `tests/rig/suite_c.py:722` | `pacman -S bird` | helper |
| `tests/rig/suite_a.py:2008` | `pacman -S opentofu` (TF.*) | skip on Fedora (opentofu in Fedora UNVERIFIED) |
| `tests/rig/takeover_flow.py:157,171,375,452` | `pacman -Q/-R/-S` dnsmasq, go | helper; go by tarball |
| suites h, k, n, o, t, y, `collect_node.py`, `migrate_flow.py` | also name pacman or Arch paths (not read in detail) | read when reached |
| `tools/ci-setup.sh` | package arrays (Arch names), `--dry-run` shows pacman | per-family name map and a `dnf` branch for `rig-dut` and `rig-client` |
| `tools/alloy-add.sh` | log shipper; its installer is probably pacman (UNVERIFIED) | dnf branch, `rig_label()` for the new names |
| `tests/rig/rignames.py`, `rig.json`, `network.json`, `rigprofile.py`, `genwf.py` | node names, labels, generated workflows | a `fedora` profile with logical names (to choose) |
| `tests/rig/ci_run.py`, `docs/ci/RIG-ACCESS.md` | dispatch and wait | own concurrency group `rig-fedora` |

### 4.3 Runner registration

Each node runs a host-mode Forgejo runner (root, a systemd unit) with the label equal to the host name (`docs/ci/RIG-NETWORK.md`, "Runner
labels"): `rig-fedora-1a`, `rig-fedora-1b`, `rig-fedora-cli`, `rig-fedora-isp`. The runner is a static Go binary, so only its unit and `git` are
needed; label its binary and work directory with `restorecon` if the unit fails to start under SELinux. The registration step in
`tools/ci-setup.sh` / `tools/dmzd-ci-rotate.sh` was not read for Arch assumptions (UNVERIFIED). Add the four nodes to `docs/ci/RIG-NETWORK.md` once
the owner names them: `ens18` 10.77.9.x lies in the range rig SA uses (`10.77.9.160-163`), so the owner must say which addresses
rig-fedora takes (Q-FED-6), plus the isonet3 and isomesh subnets.

### 4.4 Roles and stages

| Node | Role |
|---|---|
| rig-fedora-1a | firewall DUT, node A of the HA pair (`ens18` WAN, `ens19` LAN isonet3, `ens20` isomesh) |
| rig-fedora-1b | firewall DUT, node B |
| rig-fedora-cli | LAN client on isonet3 (probes in netns `lan`, as cli1) |
| rig-fedora-isp | coordinator, fake ISP, WAN peer, "internet" (as cliw); Fedora is acceptable, Arch is the fallback (Q-FED-7) |

| Stage | What | Proof | Needs |
|---|---|---|---|
| 0 inventory | on all four: `/etc/os-release`, `getenforce`, `systemctl list-units`, NM state, `nft list ruleset`, `rpm -q` of section 1, `modprobe -n nf_tables nf_conntrack`, `ip -br a`; ship the journal to Loki | one collected log; `dmzctl host check` output (expected FIX: platform) | a read-only probe workflow like `.forgejo/workflows/rig-1b-probe.yml`; no code |
| 1 takeover | 1a alone (no HA): install per 3.2, `host check`, `host takeover` from NM to networkd, `confirm`; also the rollback. SELinux permissive | ssh survives, default route, `verified:` line, no AVC | items 3, 4, 6 (first on the KVM guest); nftables.service file settled |
| 2 services up | plain apply on 1a, then one feature at a time: time (chrony), dhcp (Kea and hook), dns (dnsdist, resolver, port 53 against resolved), routing (bird) | each unit active; `nft -c`, `kea-dhcp4 -t`, `keepalived -t`, `bird -p`, `dnsdist --check-config` | item 4, Q-FED-3, dnsdist path |
| 3 HA pair | 1a and 1b over `ens20`: peer set up by hand (not `haadd`), VRRP, conntrackd, a failover and takeback | flags in `/run/dmz`, exactly one active | item 8; `hapeer/link.go:320` pacman hint only |
| 4 NAT and forward flows | cli and isp: DHCP lease from 1a, DNS through dnsdist, NAT to isp, forwarding, the hold ruleset; a reduced suite with `impl: dmzd`. **Enforcing SELinux from here** | probes pass from netns `lan`; zero AVC | tarball on the nodes; helpers (4.2) for the chosen subset |
| 5 reboot | reboot 1a and 1b, then 1a alone | units up, nft loaded, `/run/dmz` recreated, NM does not return, no relabel | stage 4 |
| 6 regression | a subset of the rig-1 suites (list after reading each for pacman use) with the `fedora` profile | a CI run green in its own concurrency group | items 9 and 10 |

Soak stays last, after everything else (owner's standing rule). Stage 4 and later dispatch only in the `rig-fedora` group.

## 5. Risks and decisions

Risks: (1) Knot Resolver 6 is not in Fedora 43 and v5 is a different config and unit layout; (2) SELinux denials of confined daemons reading what
dmzd renders (2.1), the largest unknown; (3) networkd is not installed by default and Fedora's `nftables.service` loads a different file;
(4) a takeover on Fedora Server loses the node if NM profiles or cloud-init re-assert the network at boot (check cloud-init on the image);
(5) address overlap with rig SA; (6) a second target doubles test cost while the spec says Arch only (R-APPLY-3, Q-PKG-1): without a gate it
drifts; (7) BIRD 3 against the rendered configuration.

Decision records Q-FED-1 to Q-FED-7 (decided by the owner 2026-12-01; the table is the proposal as written):

| Id | Question | Options | Recommendation |
|---|---|---|---|
| Q-FED-1 | Is Fedora a supported platform, and what happens to R-APPLY-3 | (A) second supported family, apply engine abstracted; (B) test target only: binaries run, apply with the package step off; (C) stay Arch only, rig-fedora exercises dmzd-tools only | **B first (section 3.2), A once stage 4 is green**; supersedes Q-PKG-1's "Arch only" for Fedora |
| Q-FED-2 | SELinux on supported boxes | (A) enforcing with a shipped local policy; (B) document permissive; (C) disabled | **A as the goal**, permissive in stages 0 to 3; policy built from AVC evidence and reviewed by the owner |
| Q-FED-3 | Knot Resolver 6 on Fedora | (A) CZ.NIC's upstream repository (UNVERIFIED that it serves Fedora 43); (B) render the v5 layout too; (C) another resolver; (D) wait for Fedora to ship 6 | **A if the repository exists, else D** with dns out of the Fedora stages; B is large |
| Q-FED-4 | networkd on Fedora and Debian 13 (the owner's earlier question) | (A) the takeover installs `systemd-networkd` and masks NM, as on Arch; (B) the administrator installs it first; (C) support NM-managed boxes | **A** (R-APPLY-14 and R-NET-11 already refuse NM); the same path serves Debian 13 (split package there too, UNVERIFIED) |
| Q-FED-5 | rpm signing and channel | (A) signed index, unsigned packages, as dmzd-tools; (B) sign each rpm with a dmzd key; (C) release attachments only | **A for testing, B before a stable channel** (key and release signing stay the owner's) |
| Q-FED-6 | rig-fedora addresses and CI group | owner supplies `ens18`/`ens19`/`ens20` addresses, runner tokens, names | own group `rig-fedora`; avoid 10.77.9.160-163 |
| Q-FED-7 | isp node on Fedora or Arch | Arch (reuse cliw scripts), Fedora (finds suite problems early) | **Fedora**, off the critical path |

## 6. Ordered work list

| # | Item | Size | Needs |
|---|---|---|---|
| 1 | Q-FED-1, -4, -6 decided; four nodes reachable, runners, Loki (`alloy-add.sh` name map) | S (owner) | owner |
| 2 | Stage 0 inventory (probe workflow) | S | 1 |
| 3 | Hand install per 3.2; optional `tools/fedora-install.sh` | S | 2 |
| 4 | Distribution table: `osFamily`, `osIsArch`, apply `packages` through a `PackageManager`, `pkgOf`, name map, networkd FIX row; tests with the recording runner; R-APPLY-3 and R-APPLY-43 updated; `make check` | M | Q-FED-1 |
| 5 | Correct `packaging/deps.tsv` (networkd, kea-hooks, knot, bird 3) and regenerate `docs/dev/DEPENDENCIES.md` | S | 2 |
| 6 | Local KVM guest on Fedora Cloud; V1 and V2 first | M | 4 |
| 7 | Stages 1 and 2 on 1a with AVCs collected; settle the nftables.service file and the dnsdist path | M | 3, 4, 6 |
| 8 | Stage 3: HA pair by hand; later `haadd` for dnf | M, then M | 7 |
| 9 | Rig suite helpers (package manager), `fedora` profile, generated workflow, concurrency group, `docs/ci/RIG-NETWORK.md` | M | 2, Q-FED-6 |
| 10 | Stages 4 to 6 and the regression subset | L | 8, 9 |
| 11 | SELinux: `host check` row (new requirement), fcontext rules, policy | M to L | 7, Q-FED-2 |
| 12 | Knot Resolver 6 source | S to L | Q-FED-3 |
| 13 | rpm finish (`%pre`, `%systemd_*`, twins), build in `fedora:43`, publish to `dmzd-testing`, install test in `testing.yml` (built 2.1.21: jobs `fedora-testing`, `fedora-install`; CI proof pending) | M | 5 |
| 14 | Debian 13 on the same table (apt names, `isc-kea-dhcp4-server`) | M | 4 |

Rough total: items 1 to 8 give a Fedora box that applies and survives a reboot (2 to 3 weeks); a CI-covered supported platform (items 1 to 13) is 6
to 8 weeks. Sizes are estimates from reading the code, not measurements.

## 8. First inventory (2026-12-01, run 1068)

The four nodes run **Fedora 45** (not 43: re-check the package table of section 3 against 45), kernel 7.3.6, 2 CPUs, 1.9 GB RAM, SELinux disabled, runners root. NetworkManager, firewalld and systemd-resolved are active, so the takeover (Q-FED-4) must stop NM and firewalld. All four have the same machine-id (clones): `rm /etc/machine-id; systemd-machine-id-setup` before networkd DHCP identities or HA node identity matter. fed-isp shows one NIC (ens18). Addresses: fed-cli 10.77.9.180 (renumbered from .170 on 2026-12-02: it clashed with the rig-sa shared address), fed-1b .171, fed-1a .172, fed-isp .173.

## 9. Rehearsal on the local bed (2026-12-01)

Owner: "If you can rehearse first, that would be best." Everything below ran on the local KVM bed ([tests/vm/README.md](../../tests/vm/README.md)), a throw-away
Fedora guest on this machine, no root, no rig. Nothing touched a rig. The guest is **Fedora Linux 45 Cloud Base** (the release of the rig-fedora nodes;
the mirror has it: `Fedora-Cloud-Base-Generic-45-1.4`, SHA256 checked against the CHECKSUM file), 2 GB, 2 vCPUs, `ens3` WAN (qemu user
network, DHCP 10.0.2.15), `ens4` the hub NIC. Versions seen: systemd 262, NetworkManager 1.58.1, kernel 7.2.11, nftables 1.1.6, kea 3.2.1, dnsdist 2.1.3,
knot-resolver 5.7.9 (so section 1's Fedora 43 numbers are stale for 45; Knot Resolver is still v5).

### 9.1 What was built

| File | What |
|---|---|
| `tests/vm/setup-fedora.sh` | once per machine, after `setup.sh` (it needs the qemu that script unpacks). Finds the newest release with a Cloud image (`DMZVM_FEDORA_REL=N` forces one), checks the SHA256, seeds it over cloud-init NoCloud HTTP (installs `qemu-guest-agent` and `openssh-server`, sets `selinux=0`, powers off), boots it again and writes `~/.local/dmzvm/base-fedora.qcow2` (flattened). 2 m 47 s with the image already downloaded; the 600 MB download is extra. |
| `tools/fedora-networkd-takeover.sh` | the host prep, on the box, as root: review by default, `--apply`, `--confirm`, `--rollback` (section 9.3) |
| `tests/vm/flow.py` | `DMZVM_BASE=base-fedora.qcow2` selects the base image (default unchanged). The V1 to V22 scenarios are Arch scenarios (pacman, Arch paths) and were **not** run on Fedora |

Use: `python3 tests/vm/vm.py start fed1 --base ~/.local/dmzvm/base-fedora.qcow2 --fresh` (the agent answers after about 24 s), then `vm.py sh fed1 '...'`
and `vm.py put fed1 LOCAL REMOTE`.

### 9.2 Surprises (for the bed, and for the real nodes to check)

| Finding | Detail | What it means for the rig-fedora nodes |
|---|---|---|
| **SELinux confines the guest agent** | enforcing in the cloud image; `qemu-ga` runs as `virt_qemu_ga_t` and gets "Permission denied" on `rpm`, `ip`, `systemctl`, `getenforce`. `SELINUX=disabled` in the config is not enough on Fedora 45; the kernel argument `selinux=0` is | the rigs have SELinux disabled (owner): nothing to do. The bed sets `selinux=0` in the boot-loader entry (`/boot/loader/entries/*.conf`; `grubby` was not used) |
| A btrfs guest loses its last writes when qemu is quit | `vm.py stop` (QMP quit) right after the seed lost `/root/seed-done` and the boot entry edit | the seed ends with `systemctl poweroff`, and the script waits for qemu to exit |
| The cloud image already has `systemd-networkd` and `systemd-resolved` | NetworkManager 1.58 is the active network manager; cloud-init writes `/etc/NetworkManager/system-connections/cloud-init-ens3.nmconnection` ("Generated by cloud-init. Changes will be lost."); firewalld is **not** installed | a Fedora **Server** is the rig case: no networkd, firewalld on. The rehearsal imitates it with `dnf install firewalld` and `dnf remove systemd-networkd` (both work, 20 s) |
| `dnf install systemd-networkd` upgrades systemd | networkd 262.2 needs systemd 262.2: 1 install and 8 upgrades (systemd, -libs, -udev, -resolved, -pam, ...), 13 MB, 15 s | a package upgrade happens inside the takeover. Run `dnf -y upgrade` and reboot **before** the takeover if the node is behind |
| networkd has four sockets | `systemd-networkd.socket` plus `-varlink`, `-varlink-metrics`, `-resolve-hook`; any of them starts networkd again | stopping only the service and `.socket` left networkd running after a rollback, next to NM. The script stops and disables all four |
| All clones share one machine-id | fresh overlays of one image all print `50edbd23...` | networkd's default DHCP client id is a DUID derived from the machine-id: four nodes would ask the DHCP server as one client. The script writes `ClientIdentifier=mac` in the WAN file and `--new-machine-id` regenerates the id (verified: the new id survives the reboot; `DHCPv4 Client ID: <the NIC's MAC>`) |
| NM profile on the second NIC | `Wired connection 1` on `ens4` stays "connecting" and holds `NetworkManager-wait-online` in `activating` | after the takeover only the WAN has a `.network`; the other NICs are `unmanaged` until dmzd writes their files |
| Route metric 100 becomes 1024 | NM's default, against networkd's | cosmetic on a single-WAN box |
| **dmzd's takeover rollback deletes `*-dmz-*.network`** | `rm -f /etc/systemd/network/*-dmz-*.network ...` in `/usr/lib/dmz/takeover-rollback.sh` | my first name for the WAN file, `10-dmz-wan.network`, was deleted by a **failed** dmzd takeover and the box was left with `ens3` unmanaged and no address, while the output said "verified: the default route and 0 static address(es) of the previous network are in place". The file is now `10-fedora-wan.network`. **Never name a hand-written file `*-dmz-*`.** The false "verified" for a DHCP WAN under networkd is a dmzd defect for a bug report |
| `10-fedora-wan.network` stays after a successful dmzd takeover | dmzd writes `10-dmz-wan.link/.network` by MAC and renames `ens3` to `wan0`; mine matches `Name=ens3` and so matches nothing afterwards | harmless; delete it once dmzd owns the network (checklist step 12) |

### 9.3 `tools/fedora-networkd-takeover.sh`

    tools/fedora-networkd-takeover.sh                      # review: state and plan, changes nothing (any user)
    sudo tools/fedora-networkd-takeover.sh --apply --minutes 15 [--nic ens18] [--new-machine-id]
    sudo tools/fedora-networkd-takeover.sh --confirm       # the box came back right: disarm the dead-man
    sudo tools/fedora-networkd-takeover.sh --rollback      # undo (the dead-man runs exactly this)

Order inside `--apply`: record the state to `/var/lib/dmz-fedora-takeover/before/` (addresses, routes, resolv.conf, resolvectl, NM profiles, unit states,
machine-id); `dnf -y install systemd-networkd`; write `/etc/systemd/network/10-fedora-wan.network` (DHCPv4 by NIC name and MAC, `ClientIdentifier=mac`)
**while NM still runs**; `network: {config: disabled}` into `/etc/cloud/cloud.cfg.d/99-dmz-no-network.cfg`; arm the dead-man; enable networkd, wait-online
and resolved, and make `resolv.conf` the stub link; **stop NM, disable and mask it (and wait-online and dispatcher)**; start networkd at once; disable
firewalld; optionally a new machine-id. About 40 s on the bed, 15 s of it dnf. It refuses a box with bridge, bond, VLAN, team, wireguard or VPN
profiles in NM (not converted), and a box with no default route unless `--nic` names the NIC. It leaves other NICs alone.

The dead-man is a real timer unit (`/etc/systemd/system/dmz-fedora-takeover-rollback.timer`, `OnCalendar=<absolute time>`, `Persistent=true`), not
`systemd-run`: a transient timer does not survive a reboot, and the reboot is the test. `--confirm` removes both unit files. `--rollback` removes the
timer, unmasks and enables NM, stops and disables networkd with its four sockets, removes the `.network` and the cloud-init file, restores `resolv.conf`,
re-enables firewalld if it was enabled, restores the old machine-id if `--new-machine-id` changed it, and starts NM.

### 9.4 What was proven (bed, Fedora 45, each run from a fresh overlay unless noted)

| Test | Result |
|---|---|
| review mode | prints state and plan, changes nothing, runs as non-root |
| `--apply` | networkd `routable (configured)` on `ens3` with the same 10.0.2.15 and default route, DNS through the resolved stub (`getent hosts` works), `nft list tables` empty (firewalld's tables gone), 36 to 43 s, the agent session never dropped |
| reboot | up in about 30 s; NM `masked`, firewalld inactive, networkd and resolved active, address back, `systemctl --failed` empty, the new machine-id kept, cloud-init created no NM or networkd profile (the old `cloud-init-ens3.nmconnection` stays on disk, unused) |
| `--confirm` | timer and unit files gone, the change stays |
| dead-man (apply, no confirm, 2 minutes) | at the deadline NM was `active` and enabled again within 9 s, 10.0.2.15 back with metric 100, networkd inactive, `.network` and cloud-init file removed, machine-id restored |
| dead-man across a reboot | section 9.6 |
| `--rollback` by hand | the same end state as the dead-man; a new `--apply` after it works |
| `--apply --static` (no DHCP on the network; added 2026-12-01) | the NIC keeps 10.0.2.15/24, the default route (`proto static`) and the DNS server 10.0.2.3 read from the resolved per-link setting, networkd `routable (configured)`, `getent hosts` works. First version read only `resolv.conf`, which on Fedora is the 127.0.0.53 stub, and left the node without DNS; found on the bed, fixed (per-link servers, then NM, then `resolv.conf`; a warning when none is found; `--dns` overrides). `--static` refuses a NIC without a global IPv4 address |
| `--apply` twice | idempotent: the second run re-arms the dead-man and changes nothing else (found and fixed: `nmcli` on a masked NM aborted the script under `set -e`) |

### 9.5 dmzd itself on that guest

Binaries of this checkout (`CGO_ENABLED=0 go build ./cmd/...`), copied with `vm.py put`; they run on Fedora unchanged. **No Go file was changed and
no test-only override was added.** Two tricks on the guest only, to see past the gate: a bind mount of a file with `ID=arch` over `/etc/os-release`, and a
shell `pacman` in `/usr/local/bin` that answers `-T` with "nothing missing" and fails `-S`.

| Step | Result | Where it stops |
|---|---|---|
| `dmzctl host check` | `FIX operating system: dmzd supports Arch Linux only`; NM and networkd rows ok after the script; `FIX wg`, `conntrack`, `ethtool` with a `pacman -S` hint (the finding is right, the hint is wrong); kernel modules ok; port 53 shows resolved on 127.0.0.54 | `internal/ctl/host/host.go:86` |
| `dmzctl takeover --dry-run` | works: the minimal `gateway.yml` has the right MACs, DNS from the stub, hostname | |
| `dmzctl takeover` (no tricks) | "the takeover was not started, nothing was changed ... operating system: dmzd supports Arch Linux only"; the config it wrote is removed again | the host-check gate (R-CLI-52, R-APPLY-3) |
| with the fake `ID=arch` | enters the apply and fails at the first package step: `pacman -T failed:` (`exec: "pacman": executable file not found`); then the takeover rollback runs (see 9.2 for what it did to a `*-dmz-*` file) | `Engine.packages`, `internal/apply/engine.go:325`; the takeover has no way to pass `dmz_manage_packages=false` |
| with the fake `ID=arch` and the `pacman` shim | **the takeover completes on Fedora 45** in 24 s: hold ruleset, `nftables.service` drop-in, sysctl, `10-dmz-wan/lan.link/.network`, NICs renamed `wan0` and `lan0`, resolved disabled and `/etc/resolv.conf` written (R-APPLY-40), chrony, "Verified and confirmed". Then `dmzd.service does not exist` (unit and `dmzd.tmpfiles` come from the Arch package; copying `packaging/arch/dmzd.service` to `/usr/lib/systemd/system/` and the tmpfiles file makes `systemctl enable --now dmzd` work) and `/usr/bin/dmzd-webbs` is missing, so provisioning did not start | packaging, not the engine |
| reboot after that | `wan0` and `lan0`, addresses, default route back; `nftables.service` active and loaded `inet dmz` from the drop-in; dmzd active; no failed unit; no firewalld tables. **Fedora's `/etc/sysconfig/nftables.conf` does not matter**: the dmzd drop-in resets `ExecStart`, so the "nftables.service file" question of section 2 is closed | |
| `dmzctl -c /etc/dmz/gateway.yml apply -e dmz_manage_packages=false` (the real Fedora path, no tricks) | `ok=1 changed=0` on the minimal config; idempotent | |
| plain apply with `lan.dhcp` on, Fedora Kea 3.2.1 | **`'socket-name' is invalid: invalid path specified: '/run/kea', supported path is '/var/run/kea'`** from `kea-dhcp4 -t`: Fedora's build accepts only `/var/run/kea`, Arch's accepts `/run/kea`. `libdhcp_run_script.so` is in `kea-hooks` (`/usr/lib64/kea/hooks/`), `/usr/share/kea/scripts` exists, user `kea` exists, unit `kea-dhcp4.service` as expected | the control-socket path in `internal/render/kea.go`: it needs a per-distribution value |
| plain apply with `lan.dns` on | `dnsdist.service` reads `/etc/dnsdist/dnsdist.conf`, dmzd writes `/etc/dnsdist.conf`: "Unable to read configuration file" (a `--config` drop-in is needed). Knot Resolver: `kresctl: command not found`, no `knot-resolver.service` (only `kresd@.service`, v5), so validation of `config.yaml` fails | Q-FED-3 stays a blocker for dns |

The platform check and `pacman` are the **only** things between a Fedora box and a completed takeover; after them everything behaves on networkd as on Arch.
Other Arch-isms met: the `host check` FIX hints say `pacman -S ...`, and `dmzd.service` is in no rpm yet.

### 9.6 Dead-man across a reboot

Apply with `--minutes 8 --new-machine-id`, reboot at once, never confirm. The Persistent timer was still listed after the boot ("7min left"); at the
deadline (20:40:56 guest time) the rollback ran: at 20:41:04 NetworkManager and firewalld were active again, networkd inactive, `ens3` had 10.0.2.15 back,
the original machine-id was restored, and `/etc/systemd/network` was empty. Not tested: a node that stays down past the deadline (Persistent=true is
meant to fire the rollback at the next boot; unproven), and a node whose `dnf` fails halfway (nothing has been stopped by then: the script aborts before the dead-man is armed).

### 9.7 Console checklist for the real nodes (rig-fedora-1a first, alone)

The owner has the console. Do one node completely and verify it, then the next. Until step 9 the dead-man rolls back by itself; after it `--rollback`
is a command at the console.

0. **Before touching it**, at the console, not over ssh: `ip -br a; ip r; nmcli -t connection show; systemctl is-enabled NetworkManager firewalld systemd-networkd; getenforce; cat /etc/machine-id; dnf -q check-update | head`. Write down the WAN NIC (`ens18`) and its address. Know whether the DHCP server for 10.77.9.x keys leases on the MAC: the script sets `ClientIdentifier=mac`.
1. `sudo dnf -y upgrade`, and **reboot** if the kernel or systemd changed (the networkd install upgrades systemd anyway).
2. Copy the script over (`scp tools/fedora-networkd-takeover.sh root@node:`; the last use of NM's network) and `chmod +x` it.
3. **Review**: `./fedora-networkd-takeover.sh`; read the state and the plan. It refuses bridge, bond, VLAN and VPN profiles. NM profiles on `ens19` and `ens20` are left alone (those NICs end up unmanaged, which is fine: dmzd configures them).
4. Open the console in a window of its own and keep an ssh session beside it.
5. **Apply with a long window**: `sudo ./fedora-networkd-takeover.sh --apply --static --minutes 15 --nic ens18 --new-machine-id` (`--static`: 10.77.9.x has no DHCP server, so the NIC keeps the address, gateway and DNS it has now; omit it where DHCP exists; add `--dns ADDR` if the node's DNS servers are not what it uses now) (the machine-id option on every node: the four clones share one id). Expect about 40 s and `routable (configured)`. The ssh session may drop for a few seconds (NM stops, networkd takes the NIC); reconnect.
6. Check: `ip -br a` (same address), `ip r` (default route, metric 1024), `getent hosts fedoraproject.org`, `systemctl is-active NetworkManager systemd-networkd firewalld` (inactive, active, inactive).
7. **Reboot before confirming** (`systemctl reboot`): the timer survives it, so a node that comes back wrong rolls itself back at the deadline. After the boot repeat step 6, plus `systemctl --failed` (empty) and `cat /etc/machine-id` (new).
8. If anything is wrong: wait for the deadline (15 minutes), or `sudo ./fedora-networkd-takeover.sh --rollback` at the console. Then check `nmcli device`, the address and the machine-id. If the script itself is the problem: `systemctl unmask NetworkManager NetworkManager-wait-online NetworkManager-dispatcher; systemctl enable --now NetworkManager`.
9. `sudo ./fedora-networkd-takeover.sh --confirm`, then `systemctl list-timers | grep dmz-fedora` prints nothing.
10. Only now install dmzd (section 3.2): the binaries, `packaging/arch/dmzd.service` and `dmzd.tmpfiles` by hand, the dnf packages (`wireguard-tools conntrack-tools ethtool nftables iproute chrony`; `kea kea-hooks` and `dnsdist` later), `dmzctl journal on`.
11. Until work item 4 lands (the platform gate, `pacman`) use on a rig node only `dmzctl -c FILE apply -e dmz_manage_packages=false` with a hand-written `gateway.yml`, **never** `dmzctl takeover`, and never name a file `*-dmz-*` in `/etc/systemd/network`.
12. After a dmzd apply has renamed the WAN to `wan0` and the box is confirmed: `rm /etc/systemd/network/10-fedora-wan.network; networkctl reload`.
13. Reboot once more and check the address, `nft list tables` (`inet dmz`), `systemctl --failed` and `dmzctl host check`.

The sequence that keeps a path back: networkd is installed and its `.network` written while NM still serves the session; networkd starts the moment NM
stops; the dead-man exists before NM is touched and survives a reboot; the rollback needs only systemd and the saved state; and the first use of the
console is not on the day.

### 9.8 Work items 4 and 5 on the bed (2026-12-02, dmzd 2.0.50)

Distribution table (`internal/distro`, R-APPLY-3, R-APPLY-43), `host check`/takeover networkd handling (R-CLI-52, Q-FED-4), the Kea control-socket directory and the dnsdist file per family, `packaging/deps.tsv`. Nothing touched a rig. Fedora 45 guest from `base-fedora.qcow2`, a fresh overlay each time, binaries of the checkout, no tricks (no fake `ID=arch`, no `pacman` shim).

| Run | Result |
|---|---|
| `host check` on a Server imitation (networkd removed, firewalld installed) | `ok operating system Fedora Linux`; `FIX systemd-networkd not installed (dnf install systemd-networkd)`; the `wg`, `conntrack`, `ethtool` hints say `dnf install ...` |
| `fedora-networkd-takeover.sh --apply --static`, then a plain `dmzctl apply` (packages through rpm and dnf), then `-e dmz_rename_links=true` | `installed packages: wireguard-tools conntrack-tools ethtool kea kea-hooks`; `kea-dhcp4 -t` accepts the file (`socket-name /var/run/kea/kea4-ctrl-socket`); `kea-dhcp4` active, the socket is in `/run/kea` and `dmzctl dhcp status` reads it; `inet dmz` loaded; a second apply `changed=0` |
| `dmzctl host takeover` itself (networkd not installed) | log `installing systemd-networkd (dnf)`, NetworkManager off, networkd on, the apply (packages through dnf), the rollback path first (NIC names not as configured, rolled back and verified) and then, with `--rename-links`, done and confirmed; `host check` all `ok`. `dmzd.service` is in no rpm yet, so the daemon did not start (the note the takeover prints) |

Found: `rpm -q` exits with the number of missing names (five missing is exit 5), so the query accepts any exit code while stderr is empty (TestQueryOK_RAPPLY43). `dhcpcd` is `/usr/bin/dhcpcd` on Fedora as on Arch (and `/usr/sbin/dhcpcd`, a link), so the table has no dhcpcd entry. `dnsdist` was not run on the bed: only the file path is tested at the renderer. Not run: SELinux (the bed has it off), Knot Resolver (Q-FED-3), HA, the rpm.


## 10. Stages 1 and 2 on rig-fed-1a: the workflow and its rehearsal (2026-12-02)

Work items 3 and 7 are `.forgejo/workflows/rig-fed-1a-stage.yml` (dispatch only, concurrency group `fed`, one node, plain git and shell) running `tests/rig/fed_stage.py`
(`TEST FD.<phase>.<id> PASS|FAIL [fed-1a]` lines; unit test `tests/test_fed_stage.py`). One phase per dispatch, input `phase`:

| Phase | What it does |
|---|---|
| `probe` | read-only: networkd active, NetworkManager not, the owner's `10-fedora-wan.network` present, WAN address and default route, DNS |
| `proof` | builds `dmzd` and `dmzctl` on the node (Go from dnf's PATH or the go.dev tarball as `dmzd_build.py` does; no Zig: the lease hook is not needed before `register_leases`), installs them with `packaging/arch/dmzd.service` and the tmpfiles file by hand (3.2), writes the stage 1 document from the facts the node has, **then proves the way back**: (A) `dmzctl apply --window 1` through the daemon, never confirmed, must be undone by dmzd; (B) a second apply, then the external dead-man fired by hand must leave the node as `probe` saw it. Nothing is kept |
| `stage1` | the same apply on a 5 minute window, `dmzctl confirm`, then `host check`, ruleset (`nft -c`), ssh rule, units and their enabling, `status`, `doctor`, `test`, `converged`, chrony synchronised, `systemctl --failed` |
| `reboot` | arms the dead-man, reboots; the job `post` (after the boot) repeats the stage 1 checks and disarms |
| `stage2` | `time`, `dhcp`, `dns`, `routing` one after the other, each on a 4 minute window: the apply through the daemon (it installs the packages), the validator on the files the apply wrote (`chronyd -p`, `kea-dhcp4 -t`, `bird -p`), then `confirm`. (`dnsdist --check-config` on the file the apply wrote; a real query through dnsdist to the forwarder; no Knot, R-DNS-31) |

Safety: the WAN is the management NIC, so every change goes through the daemon's apply (R-APPLY-52), never `-e`, `--tags` or `dmzctl takeover`; the document keeps the NIC names (`ens18`, `ens19`: no rename); `wan_to_local: [icmp, ssh]` stays; an external
dead-man (a real systemd timer with `Persistent=true`, `/usr/local/sbin/fed-stage-deadman.sh`) is armed before the first apply and disarmed only when every check passed: it stops dmzd, deletes `table inet dmz` and the dmz-written network files, restores
`resolv.conf` and runs `networkctl reconfigure`. It never matches the owner's WAN file (not `*-dmz-*`, 9.2).

Rehearsal on the local bed (Fedora 45 guest, networkd taken over with `--static`, binaries of the checkout, `FED_WAN=ens3 FED_LAN=ens4 FED_BINDIR=...`): found **three defects of the harness** (a `systemctl stop` that names an unloaded unit stops nothing, so the dead-man
left dmzd running; chrony needs a moment to synchronise; a masked `NetworkManager-wait-online` is "failed") and **three of dmzd**: [report-87](../../bug_reports/report-87.md) (a rolled-back first apply leaves `table inet dmz` loaded), [report-88](../../bug_reports/report-88.md)
(`dmzd serve` exits 1 at boot recovery when the file to reload for is already gone), [report-89](../../bug_reports/report-89.md) (a feature whose packages are missing cannot be applied through the daemon: the plan's check run fails on the absent unit;
the in-process path of 9.8 does not show it). Results: proof 28 pass and 1 fail (report-87), stage 1 and the reboot all pass (27 checks after the boot), stage 2 time, dhcp and routing pass, dns blocked by Q-FED-3.

First run on the node (2026-12-02, master 9542788e): probe run 1095 pass (ens18 10.77.9.172/24 via 10.77.9.1, DNS 172.16.77.21). Proof run 1096: build and install pass, A: dmzd rolled the unconfirmed apply back (`rolling back` logged), the management path never broke, but the rollback left the unused-NIC file, the LAN address and the table ([report-90](../../bug_reports/report-90.md), report-87); the harness stopped there (since changed to record and go on to the dead-man proof B).

### 10.1 Results on rig-fed-1a (2026-12-02, master 938662d1 for the last runs)

| Run | Phase | Result |
|---|---|---|
| 1095 | probe | 4 pass: ens18 10.77.9.172/24 via 10.77.9.1, networkd active, NM off |
| 1096, 1100 | proof (first versions) | the harness raced the rollback (it finishes about a minute after dmzd's `rolling back` line, and a new apply is refused until then); fixed |
| 1103, 1110 | proof | **dmzd's rollback and the external dead-man are both proven on the node**: 29 to 28 pass; fails are findings: A.table (report-87), A.addr/files (report-90) |
| 1104, 1111 | stage1 | 29 and 30 pass (apply through the daemon, confirm, ruleset `nft -c`, ssh rule, units enabled, chrony synchronised, `status`, `test`, `converged`, no failed unit); the one fail was `doctor` AL-NET-1: the hypervisor gives ens18 MTU 9100, the document now declares the NIC at 1500, which applies at the next boot (the MTU row) |
| 1105, 1112 | reboot + post | node back as left, ruleset, units, time, `host check`, `test`, `converged` pass; after run 1112 the MTU is 1500; fails: `bird.service` failed at boot after stage 2 had come and gone (report-91) |
| 1107 | stage2 | time, dhcp (`kea-dhcp4 -t`, `/var/run/kea`, `dmzctl dhcp status`, udp 67), routing (`bird -p`, `birdc`) pass (38 pass); dns: `dnsdist --check-config` passes on the rendered file, the apply is refused (no `knot-resolver.service`, Q-FED-3) |

Second series (2026-12-03, master 2.0.66 and harness fixes up to 3b19f0e8): proof run 1199 **31 pass, 0 fail**: dmzd's rollback of an unconfirmed first apply removes `table inet dmz` and the ens19 address (reports 87, 90, 95) and the external dead-man restores the node; stage1 run 1200 **32 pass** (including `dmzctl test`, report-94, and no failed unit, report-91/95); stage2 run 1201 **43 pass** (time, dhcp, dns through dnsdist only per R-DNS-31, routing). Reboot phases (runs 1180, 1183): all checks pass after the boot. Defects of the harness found on the way: the dead-man left `/etc/dmz/nftables.*` and the pending apply and snapshot behind (a restart of dmzd rolled into the old files), the apply started before the socket had a listener (in-process, no window), and `A.table` was judged before the rollback's last step. A proof run needs a node the previous dead-man has cleaned: run `proof` twice after a `stage` phase.

Third series (2026-12-05, master 2.1.20): proof run 1275 29 pass, 2 fail (`A.table`, `A.addr`): not a dmzd regression. The node still carried stage2's state of 2026-12-03 (table, dmz network files, the LAN address, Kea, dnsdist and bird files), so the "first" apply was not a first one and dmzd's rollback rightly put that state back. The proof now restores the pre-dmzd baseline first with the dead-man's own script and records it (`FD.PROOF.clean`, tests/test_fed_stage.py `CleanSlate`).

Work item 13 (2026-12-05, 2.1.21): `testing.yml` builds `packaging/rpm/dmzd.spec` in fedora:43 (job `fedora-testing`: the Kea hook links the build machine's glibc, so not in the Arch container), release `0.<run>` like the dmzd-tools rpm, uploads dmzd, dmzd-webbs and dmzd-features to the RPM group dmzd-testing, and `fedora-install` installs `dmzd dmzd-features` on a clean fedora:43 from the registry (every Requires resolved from Fedora's repositories). The spec gained the Arch install hooks' behaviour: the upgrade restore point (R-CLI-55, `%pre`), a try-restart after an upgrade, the first-install guidance. docs/install/INSTALL-OTHER.md "The daemon on Fedora". Per-package rpm signing stays the owner's release step (Q-FED-5).

Not covered: SELinux (the nodes have it off; AVC collection is item 11), a DHCP client on isonet3 (no client node is taken over: rig-fed-cli), the BGP session (no core router on isonet3), HA (stage 3 needs rig-fed-1b taken over), Knot Resolver.

Q-FED-3, decided (owner 2026-12-02: "for fedora, yes, just use dnsdist for forwarding for the moment, and we'll return to knot later"): built as **R-DNS-31** (2.0.57 line, branch fed-dns). No `dns.backend` key (the schema is the owner's): the family decides (`distro.Family.DnsForwardOnly`). On Fedora, `dnsdist.conf` has one server per upstream address (`dns.upstream.servers`, else the first LAN's forwarders, else `wan.dns`) in the pool `rec`, and no Knot file, package, unit, validator or restart is in the plan. No recursion and no DNSSEC validation on the box. Port 53: dnsdist binds the wildcard, so the resolved stub on 127.0.0.53 must be gone; with `lan.dns` on the takeover and `host suppress` already stop and mask `systemd-resolved` and its sockets (checked in `internal/ctl/host/suppress.go`). Stage 2 `dns` now goes through the daemon like the other blocks: the dnf pre-install and the render-only validation are gone (report-89 is fixed in 2.0.53; rig proof pending), and the block checks `dnsdist --check-config`, the forwarder addresses in the file, no Knot, a real A query on the LAN address and `showServers()` up. Later: CZ.NIC's repository for Knot Resolver 6 once someone has checked it serves Fedora 45, then a recursive option on Fedora.

**2026-12-10, stage 3 (the HA pair).** `.forgejo/workflows/rig-fed-pair.yml` runs tests/rig/fed_pair.py on rig-fed-1a and rig-fed-1b (and rig-fed-cli as the LAN client): prep, pair, check, failover, finish, one job per node and step, the `needs:` as barriers (no coordinator). It runs under the dmzd_t module with the AVC report after each step, so the rules HA needs come from evidence (R-SEC-49's HA gap). Both firewalls need the owner's networkd takeover first (tools/fedora-networkd-takeover.sh); rig-fed-1b boots enforcing. The finish step always puts both nodes back at their pre-dmzd baseline, so the single-node stage runs on rig-fed-1a are unaffected.

**2026-12-10, stage 3 done for a VIP pair without DHCP.** Evidence rounds 1512 to 1530 (`domain=permissive`: dmzd_t alone permissive on the node) gave the module its HA rules (0.5.0 to 1.0.0) and found report-123 (a rollback restarted a service that was stopped before the apply) and four harness gaps (dmz-ha-guard not installed, the doctor not read as JSON, rig-fed-cli without a LAN address, the probe count). Run 1538 (dmzd_t enforcing, dontaudit off) passed every step on both nodes, the client losing no probe through the failover and the takeback; run 1539 (dontaudit on) logged no denial, its one failure the role-change counter (R-HA-30) the earlier runs had left in /var/lib/dmz, which the pair's prep and finish now remove. Next on the pair: DHCP (kea), then VPN and IPsec.
