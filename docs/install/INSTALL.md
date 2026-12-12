# Installing dmzd on Arch Linux

For a first field unit (a single box), follow [FIELD-RUNBOOK.md](FIELD-RUNBOOK.md); this page is background.

In a hurry: [QUICKSTART.md](QUICKSTART.md).

Arch Linux is the only supported platform. Start from a base install with working networking and SSH.

## 1. Get the packages

Released builds are downloadable from the Firewallers organization (release attachments, the Arch registry, the generic registry: [RELEASING.md](../ci/RELEASING.md), [CI.md](../ci/CI.md)). CI also builds them (`.forgejo/workflows/build-packages.yml`, runner git-ci-0): the artifact `dmzd-arch` holds `dmzd`, `dmzd-features`, `terraform-provider-dmz` and `SHA256SUMS`. Or build them yourself:

    git clone https://git.ashbyte.com/Firewallers/dmzd && cd dmzd/packaging/arch && makepkg -s      # or: packaging/build.sh arch (in a container)

### Until the packages are signed: check the checksums first

A release attaches the packages and `SHA256SUMS`, but not signatures yet (Q-PKG-6). `pacman -U <URL>` fetches a `.sig` file next to each package and fails when it is missing, so install from a downloaded file instead, after checking it:

    curl -LO https://git.ashbyte.com/Firewallers/dmzd/releases/download/<tag>/SHA256SUMS
    curl -LO https://git.ashbyte.com/Firewallers/dmzd/releases/download/<tag>/dmzd-tools-<version>-x86_64.pkg.tar.zst
    sha256sum -c --ignore-missing SHA256SUMS      # every file you downloaded must say OK
    sudo pacman -U ./dmzd-tools-<version>-x86_64.pkg.tar.zst

The check only shows that the file matches the list on the same server; it is not a signature. Use it for testing until Q-PKG-6 is decided.

## 2. Install

From the registry, add its key and the repository first (once; [INSTALL-ARCH.md](INSTALL-ARCH.md) explains each step):

    # 1. the repository key, once (check the fingerprint before you sign it; do not answer "y" to pacman's key import prompt instead)
    curl -fsS https://git.ashbyte.com/api/packages/Firewallers/arch/repository.key | sudo pacman-key --add -
    sudo pacman-key --finger 22D333108EE6BE1EA7A4A4214480564A7CB251A9      # must print exactly this fingerprint
    sudo pacman-key --lsign-key 22D333108EE6BE1EA7A4A4214480564A7CB251A9
    # 2. the repository, once: two lines at the end of /etc/pacman.conf (keep the default SigLevel; safe to run again)
    grep -q '^\[dmzd-testing\]' /etc/pacman.conf || printf '\n[dmzd-testing]\nServer = https://git.ashbyte.com/api/packages/Firewallers/arch/dmzd-testing/x86_64\n' | sudo tee -a /etc/pacman.conf

Then:

    sudo pacman -Sy dmzd-all                     # from the registry: the whole box in one name (R-CLI-75)
    pacman -U dmzd-keyring-*.pkg.tar.zst dmzd-tools-*.pkg.tar.zst dmzd-[0-9]*.pkg.tar.zst dmzd-features-*.pkg.tar.zst dmzd-webbs-*.pkg.tar.zst dmzd-all-*.pkg.tar.zst   # from files

**Debian, Ubuntu, Fedora, CentOS Stream, RHEL.** The firewall runs Arch. For a workstation, `dmzd-tools` (dmzctl, dmz-mcp) is in apt and dnf
repositories, tested on each of those distributions by CI: [INSTALL-OTHER.md](INSTALL-OTHER.md). The daemon packages for those distributions
have build recipes only (`packaging/debian`, `packaging/rpm/dmzd.spec`; no repository, no test; they also need Zig or the hook opt-out, Q-DNS-10).

`dmzd-all` has no files; it depends on `dmzd-tools`, `dmzd`, `dmzd-features`, `dmzd-webbs` and `dmzd-keyring`, and not on `dmzd-admin` or `terraform-provider-dmz`.

`dmzd-tools` brings `dmzctl` and `dmz-mcp` (`dmzd` depends on it); `dmzd` brings the daemon programs (`dmzd`, `dmz-setup`, `dmz-client`, `dmz-vpn`, `dmz-ha-guard`, `dmzd-witness`) and the units. `dmzd-features` pulls in every feature dependency (Kea, dnsdist, Knot Resolver, keepalived,
bird, radvd, dhcpcd, ...); install only `dmzd` if you want a subset, and the apply installs what the configuration needs.
`terraform-provider-dmz` is for the workstation Terraform runs on, not for the firewall.

On a road-warrior machine of an HA pair, `systemctl enable --now dmz-client-watch@<tunnel>` runs `dmz-client watch <tunnel>`: after a failover the client does not start a new handshake by itself, and the watchdog restarts a stalled one within about 30 s (Q-HA-7; `--threshold` and `--interval` change the timing).

## 3. Set the box up: `dmzctl takeover` or `dmzctl bootstrap`

**Installing the packages changes nothing on the box.** dmzd configures nothing until a takeover has handed it the interfaces. Do not run `dmzctl apply` on a box
that has not been taken over: the apply refuses, or renders for NIC names the box does not have yet.

| The box is | Run | Guide |
|---|---|---|
| one firewall (no pair) | `sudo dmzctl takeover`, then configure in the browser | [FIELD-RUNBOOK.md](FIELD-RUNBOOK.md) section 3 |
| one firewall, with your own configuration (`node.yml` and `dmzd.yml`) | `sudo dmzctl bootstrap` | below |
| an HA pair | set the primary up as one firewall (above); on the new box `sudo dmzctl bootstrap --for-pair` (checks and prepares it, prints the next line); then on the primary `sudo dmzctl ha add admin@<second box>`: it reaches the second box over ssh, checks it with you, and carries the configuration and the secrets (no token to copy) | [HA-ADD.md](HA-ADD.md) |
| (older) an HA pair with `bootstrap` | `sudo dmzctl bootstrap` on the primary, then `sudo dmzctl bootstrap --join TOKEN` on the secondary; still works, `ha add` is the way (Q-CLI-25) | [BOOTSTRAP.md](BOOTSTRAP.md) |

**Run it at the console** (physical, or the VM console), not only over ssh. The takeover renames the NICs (`ens18` becomes `wan0`, `lan0`, `ha0`) and changes
their configuration; ssh may drop, and a rename of a NIC that is up needs `--rename-links`, which drops each link briefly. Have `dmzctl journal on` run first,
so that a failure can be read back from `/var/log/dmz/journal/`.

### `dmzctl bootstrap`, one box

    sudo dmzctl bootstrap --dry-run       # the plan; nothing is written
    sudo dmzctl bootstrap                 # no dmzd.yml: writes a draft from the running network and stops
    sudo $EDITOR /etc/dmz/dmzd.yml     # review the draft: MACs, addresses, what is open
    sudo dmzctl bootstrap                 # the plan, asks, takes over, applies
    sudo dmzctl host confirm              # within 10 minutes, once you can still reach the box
    sudo dmzctl bootstrap                 # says `nothing to do`: the box is done

Without the `host confirm` the box rolls back to its old network by itself when the 10 minutes are up (`--window MIN` changes it). Bootstrap never confirms for you.

### `dmzctl bootstrap`, an HA pair

Write both `node.yml` files (and the one `dmzd.yml`) first ([HA-SETUP.md](HA-SETUP.md)): the same `vrid` and VIPs, the HA addresses mirrored, `ha.role: primary` on one node and
`secondary` on the other. Both nodes need their console, and the secondary's root needs an ssh key the primary's root accepts.

1. **Primary**, at its console:

        sudo dmzctl bootstrap
        sudo dmzctl host confirm

   It creates the HA secret and sync key, takes over (the NICs get the config's names, `ha0` among them), applies, and prints a **pairing token**
   (`dmzpair1.…`, valid 30 minutes, no secret in it). Its last step, `linkpair`, ends `refused` because no peer answers yet: that is expected, step 3 does it.
2. **Secondary**, at its console:

        sudo dmzctl bootstrap --join dmzpair1.…
        sudo dmzctl host confirm

   It fetches the secret and the keys from the primary over ssh (host key pinned from the token), checks that both nodes hold the same files, and takes over.
3. **Pair the HA link**: run the same command again on **both nodes at about the same time** (`sudo dmzctl bootstrap` on the primary, the same
   `--join` line on the secondary; the steps already done say `ok`). Each console shows a six-digit code; **check that both show the
   same code**, then answer `y` on both. A different code means another host is on the link: answer `n`.
4. Check, on either node: `dmzctl ha status` (both nodes, the guard, `key pinned`) and `dmzctl doctor`. A further `dmzctl bootstrap` says `nothing to do`.

### Reading the output

Every run prints the plan, asks, and then one row per step:

| Word | Meaning |
|---|---|
| `ok` | already done; nothing changed |
| `would change` | the plan: what the run will do once you answer `y` |
| `changed` | done in this run |
| `refused` | stopped here; the row says why. Everything before it stays done |

`stopped; what was done stays` means: fix what the `refused` row names and run **the same command** again. It continues where it stopped; steps already done
say `ok`. The steps, in order: `preflight` (the checks of `dmzctl host check`), `config`, `validate`, `secrets`, `takeover`, `pairing` (primary) or the join
(secondary), `linkpair` (pairs only). What each one checks and refuses: [BOOTSTRAP.md](BOOTSTRAP.md#the-steps).

### When it stops

| The row says | What to do |
|---|---|
| `takeover  waiting for you: dmzctl host confirm` | the takeover ran; check that you can reach the box, then `sudo dmzctl host confirm` and run bootstrap again |
| `takeover  ... failed (it rolled back; see above)` | read the lines above it; `dmzctl host status` has the log. A NIC that keeps its kernel name needs `sudo dmzctl bootstrap --rename-links` (at the console) |
| `takeover` refuses with `lock-out` | your ssh session would be cut: run it at the console, or add `ssh` to `firewall.wan_to_local` |
| `linkpair  the HA link ha0 does not exist on this box` | the takeover has not renamed the NICs: `dmzctl host status`, then `sudo dmzctl bootstrap --rename-links` at the console |
| `linkpair  dmzctl ha pair did not pin the peer` | the other node was not pairing at the same moment, or a code was declined: run bootstrap again on both nodes together |
| `THE NETWORK WAS NOT RESTORED` | run at the console the commands it lists |

To go back while a takeover waits for its confirm: `sudo dmzctl bootstrap rollback`. After a confirm, a restore point is the way back
([BOOTSTRAP.md](BOOTSTRAP.md#going-back-now)).

### Check that the box is taken over

    dmzctl host status          # state: confirmed
    ip -br link                 # the config's names: wan0, lan0 (and ha0 on a pair), not ens18 or enp1s0

### By hand: what bootstrap runs

Only when you want to run each step yourself on a single box. For a pair, use `dmzctl bootstrap`: it also makes and copies the HA secrets and pairs the nodes, which these commands do not.

    dmzctl host check                what stands in the way
    dmzctl host adopt --write        a draft /etc/dmz/node.yml and dmzd.yml from the network the box has now
    $EDITOR /etc/dmz/node.yml     review it (dmzctl edit node): the WAN keeps its address (DHCP stays DHCP), the next NIC becomes the LAN
    dmzctl validate
    dmzctl host takeover             stops NetworkManager and what competes with dmzd, starts systemd-networkd, applies the config
    dmzctl host confirm              within 10 minutes (`--window` changes it): keeps it and masks NetworkManager

- `adopt` only reads the box. It keeps your SSH session reachable: if you are logged in over the WAN-side NIC, `wan_to_local` keeps `ssh`. With one NIC it writes a placeholder LAN section that does not validate until you give it the second NIC's MAC.
- `takeover` refuses before it changes anything (F1) when the config names a secret file the apply needs and that does not exist (the HA password `/etc/dmz/ha/vrrp.secret` and sync key `/etc/dmz/ha/sync.key` of an HA pair: `dmzctl bootstrap` creates them, or copy them from the first node), and, when you run it over ssh, when the new firewall would cut your own session: your session arrives on the interface the config makes the WAN and `firewall.wan_to_local` has no `ssh`, or on an interface no zone names (the row `lock-out` says so). Run it from the console, or add `ssh` to `firewall.wan_to_local` (that opens ssh on the WAN, rate-limited). While the hold ruleset is in force ssh is admitted only on the other interfaces (`firewall.hold_ssh`), so a WAN-side session may drop briefly during the apply even then; `host check` warns about it.
- `takeover` arms a timer first. If anything fails, or you do not confirm in time, the box goes back to NetworkManager by itself (`/usr/lib/dmz/takeover-rollback.sh`). A rollback started by `host rollback` or by a failed step runs that script to its end and then checks that the default route and the static addresses the box had are back (`verified: ...`). The takeover records the firewall (`/var/lib/dmz/takeover-before/`: the live ruleset, `/etc/nftables.conf`, the state of `nftables.service` and sshd, the drop-ins) before it changes anything; a rollback restores it, so the hold ruleset is not loaded at the next boot, and checks that sshd is active, port 22 listens and no new drop-policy table is left. If it prints a block `THE NETWORK WAS NOT RESTORED`, go to the console and run the commands it lists (`sh /usr/lib/dmz/takeover-rollback.sh`, then `sh /usr/lib/dmz/takeover-live-restore.sh`, or the `ip addr add` / `ip route replace` lines it prints); `dmzctl host status` says `failed`.
- `dmzctl host check` lists what is left to fix: NetworkManager or netctl active, a missing tool, a docker daemon (it installs firewall rules of its own; on a firewall run `systemctl mask --now docker.service docker.socket`).

### What the takeover stops

The takeover is meant to be commanding: it suppresses every service that competes with what your `dmzd.yml` turns on, says so one line each (`suppressed dnsmasq.service: it would hold port 53 (dns is on)`) and records it in `/var/lib/dmz/takeover-suppressed.json`.

- Always: other network managers (NetworkManager, connman, wicd) and other firewall managers (firewalld, ufw, iptables.service, ip6tables.service, shorewall).
- With `dns` on: systemd-resolved (and its sockets, `systemd-resolved-varlink.socket`, `systemd-resolved-monitor.socket`, `systemd-resolved.socket`: it is socket-activated, so stopping only the service would let a client start it again), dnsmasq, unbound, named, bind9, pdns, stubby and anything else that holds port 53. On a stock Arch box this is the normal case: systemd-resolved with its stub on 127.0.0.53 is stopped, and `host check` says `ok` for it. A different DNS server on port 53 shows as `warn` ("the takeover will stop it"). If a process is not a unit it gets SIGTERM, then SIGKILL after 5 seconds, and the rollback does not restart it.
- With DHCP on: dhcpd, isc-dhcp-server, dnsmasq. With the time service on: systemd-timesyncd, ntpd. With routing on: frr, quagga.
- Never: sshd and your session, dmzd's own units and the services dmzd renders (dnsdist, Kea, chrony, bird, keepalived, ...). `--keep UNIT` (repeatable) leaves a unit alone; if it still holds a port dmzd needs, the takeover refuses before changing anything.

Until you confirm, the rollback (the timer, a failed step, `dmzctl host rollback`) enables and starts again what was stopped. `dmzctl host confirm` masks exactly those units, so a package update or a reboot does not bring them back. After the apply, the takeover checks that dnsdist holds port 53 and rolls back if not; `dmzctl doctor` warns if systemd-resolved is still the box's resolver.

## 4. Run the daemon

    systemctl enable --now dmzd          # /run/dmz/dmzd.sock, root only; starts only when /etc/dmz/dmzd.yml exists
    dmzd token create admin apply        # for the WebUI and Terraform on a network listener (docs/admin/OBSERVABILITY.md for metrics)

The WebUI is at `/ui/` on the listener: `api: {listen: <LAN address>:8443}` in dmzd.yml (schema 2), then apply (R-API-14). Prometheus, Alertmanager and Grafana files are in `/usr/share/dmzd/observability/`.

## Running dmzd in a virtual machine

A guest boot that stalls is most often the host's doing: dmzd's boot check (R-ALERT-9) raises AL-BOOT-2 when the kernel saw a stall and AL-BOOT-3 when
storage was slow, and both point here. On the hypervisor host, in this order:

1. **The VM's disk.** A disk controller with its own IO thread (on Proxmox `scsihw: virtio-scsi-single` and `iothread=1` on the disk), `aio=io_uring`
   or `native`, and `cache=none`. Turn `discard` off if the backing store is thin LVM or ZFS without a fast pool: a burst of discards at boot can stall
   writes.
2. **The backing store.** ZFS: every fsync goes through the ZIL, so a pool without a fast log device stalls under load (`zpool iostat -l 1` during a
   reboot); one slow disk drags the pool (`zpool status`). Thin LVM: a pool or its metadata near full stalls writes (`lvs`). Spinning disks shared with
   busy VMs stall boots.
3. **The host's pressure during a reboot.** `/proc/pressure/io` and `/proc/pressure/cpu` (`some avg10` above a few percent), `iostat -x 1`, and what
   else ran at the time (backups, replication, scrubs).
4. **CPU.** The vCPUs of all running VMs against the host's cores, KSM, and memory ballooning (turn it off for a firewall VM).

`dmzctl doctor` shows the boot's stages and findings in its `boot` lines.

## Shell completion

Every command-line program prints its own bash completion script: `source <(dmzctl completion bash)` (the same for `dmzd`, `dmz-client`, `dmz-vpn`,
`dmz-mcp`, `dmz-ha-guard`, `dmzd-witness` and `dmzd-webbs`; `dmz-setup --completion bash`). The packages install the scripts under
`/usr/share/bash-completion/completions/`, so a new login shell has them (with the `bash-completion` package; without it the script still works when sourced).

## What the package does not do (yet)

It does not turn on the API listener, create tokens, or install the observability files into Prometheus or Grafana: those depend on your network. Package signing and a repository (so `pacman -S dmzd` works) are not set up; the CI artifacts are installed with `pacman -U`.
