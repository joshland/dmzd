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

    sudo pacman -Sy dmzd-all                     # from the registry: the whole box in one name (R-CLI-75)
    pacman -U dmzd-keyring-*.pkg.tar.zst dmzd-tools-*.pkg.tar.zst dmzd-[0-9]*.pkg.tar.zst dmzd-features-*.pkg.tar.zst dmzd-webbs-*.pkg.tar.zst dmzd-all-*.pkg.tar.zst   # from files

`dmzd-all` has no files; it depends on `dmzd-tools`, `dmzd`, `dmzd-features`, `dmzd-webbs` and `dmzd-keyring`, and not on `dmzd-admin` or `terraform-provider-dmz`.

`dmzd-tools` brings `dmzctl` and `dmz-mcp` (`dmzd` depends on it); `dmzd` brings the daemon programs (`dmzd`, `dmz-setup`, `dmz-client`, `dmz-vpn`, `dmz-ha-guard`, `dmzd-witness`) and the units. `dmzd-features` pulls in every feature dependency (Kea, dnsdist, Knot Resolver, keepalived,
bird, radvd, dhcpcd, ...); install only `dmzd` if you want a subset, and the apply installs what the configuration needs.
`terraform-provider-dmz` is for the workstation Terraform runs on, not for the firewall.

On a road-warrior machine of an HA pair, `systemctl enable --now dmz-client-watch@<tunnel>` runs `dmz-client watch <tunnel>`: after a failover the client does not start a new handshake by itself, and the watchdog restarts a stalled one within about 30 s (Q-HA-7; `--threshold` and `--interval` change the timing).

### Upgrading to 1.33.6: the secret files moved

Every secret file named in `gateway.yml` now lies directly in the directory of its kind (R-SEC-41, Q-SEC-3), mode 0700: `/etc/dmz/ha/vrrp.secret`, `/etc/dmz/ha/sync.key`,
`/etc/dmz/he/update.secret`, `/etc/dmz/peer/api.token` and `/etc/dmz/ospf/<name>.key` (it was `/etc/dmz/ha.secret`, `ha-sync.key`, `he.secret`, `admin/peer.token`, `ospf.<name>.key`).
The package moves the files and rewrites the paths in `/etc/dmz/gateway.yml` when it is installed or upgraded (`dmzctl secret migrate`, idempotent; run it yourself if the
package output says it left something). A path that is not one of the old names, or a file that exists in both places with different content, is left for you; the daemon
refuses a config that names a flat path, and `dmzctl doctor` says which. Run `dmzctl apply` afterwards so that the rendered files (the OSPF key include) name the new paths.
On an HA pair, upgrade both nodes; the two files on the nodes stay the same, only their place changes.

## 3. Hand the interfaces to dmzd

On the box, as root, ideally on its console (or with a second SSH session open):

    dmzctl host check                what stands in the way
    dmzctl host adopt --write        a draft /etc/dmz/gateway.yml from the network the box has now
    $EDITOR /etc/dmz/gateway.yml     review it: the WAN keeps its address (DHCP stays DHCP), the next NIC becomes the LAN
    dmzctl validate
    dmzctl host takeover             stops NetworkManager and what competes with dmzd, starts systemd-networkd, applies the config
    dmzctl host confirm              within 10 minutes (`--window` changes it): keeps it and masks NetworkManager

- `adopt` only reads the box. It keeps your SSH session reachable: if you are logged in over the WAN-side NIC, `wan_to_local` keeps `ssh`. With one NIC it writes a placeholder LAN section that does not validate until you give it the second NIC's MAC.
- `takeover` refuses before it changes anything (F1) when the config names a secret file the apply needs and that does not exist (the HA password `/etc/dmz/ha/vrrp.secret` and sync key `/etc/dmz/ha/sync.key` of an HA pair: `dmzctl bootstrap` creates them, or copy them from the first node), and, when you run it over ssh, when the new firewall would cut your own session: your session arrives on the interface the config makes the WAN and `firewall.wan_to_local` has no `ssh`, or on an interface no zone names (the row `lock-out` says so). Run it from the console, or add `ssh` to `firewall.wan_to_local` (that opens ssh on the WAN, rate-limited). While the hold ruleset is in force ssh is admitted only on the other interfaces (`firewall.hold_ssh`), so a WAN-side session may drop briefly during the apply even then; `host check` warns about it.
- `takeover` arms a timer first. If anything fails, or you do not confirm in time, the box goes back to NetworkManager by itself (`/usr/lib/dmz/takeover-rollback.sh`). A rollback started by `host rollback` or by a failed step runs that script to its end and then checks that the default route and the static addresses the box had are back (`verified: ...`). The takeover records the firewall (`/var/lib/dmz/takeover-before/`: the live ruleset, `/etc/nftables.conf`, the state of `nftables.service` and sshd, the drop-ins) before it changes anything; a rollback restores it, so the hold ruleset is not loaded at the next boot, and checks that sshd is active, port 22 listens and no new drop-policy table is left. If it prints a block `THE NETWORK WAS NOT RESTORED`, go to the console and run the commands it lists (`sh /usr/lib/dmz/takeover-rollback.sh`, then `sh /usr/lib/dmz/takeover-live-restore.sh`, or the `ip addr add` / `ip route replace` lines it prints); `dmzctl host status` says `failed`.
- `dmzctl host check` lists what is left to fix: NetworkManager or netctl active, a missing tool, a docker daemon (it installs firewall rules of its own; on a firewall run `systemctl mask --now docker.service docker.socket`).

### What the takeover stops

The takeover is meant to be commanding: it suppresses every service that competes with what your `gateway.yml` turns on, says so one line each (`suppressed dnsmasq.service: it would hold port 53 (dns is on)`) and records it in `/var/lib/dmz/takeover-suppressed.json`.

- Always: other network managers (NetworkManager, connman, wicd) and other firewall managers (firewalld, ufw, iptables.service, ip6tables.service, shorewall).
- With `dns` on: systemd-resolved (and its sockets, `systemd-resolved-varlink.socket`, `systemd-resolved-monitor.socket`, `systemd-resolved.socket`: it is socket-activated, so stopping only the service would let a client start it again), dnsmasq, unbound, named, bind9, pdns, stubby and anything else that holds port 53. On a stock Arch box this is the normal case: systemd-resolved with its stub on 127.0.0.53 is stopped, and `host check` says `ok` for it. A different DNS server on port 53 shows as `warn` ("the takeover will stop it"). If a process is not a unit it gets SIGTERM, then SIGKILL after 5 seconds, and the rollback does not restart it.
- With DHCP on: dhcpd, isc-dhcp-server, dnsmasq. With the time service on: systemd-timesyncd, ntpd. With routing on: frr, quagga.
- Never: sshd and your session, dmzd's own units and the services dmzd renders (dnsdist, Kea, chrony, bird, keepalived, ...). `--keep UNIT` (repeatable) leaves a unit alone; if it still holds a port dmzd needs, the takeover refuses before changing anything.

Until you confirm, the rollback (the timer, a failed step, `dmzctl host rollback`) enables and starts again what was stopped. `dmzctl host confirm` masks exactly those units, so a package update or a reboot does not bring them back. After the apply, the takeover checks that dnsdist holds port 53 and rolls back if not; `dmzctl doctor` warns if systemd-resolved is still the box's resolver.

Instead of the three commands above, `dmzctl bootstrap` does them in order and goes on for an HA pair: [BOOTSTRAP.md](BOOTSTRAP.md). Two nodes: [HA-SETUP.md](HA-SETUP.md); changing a secret or key
later: [KEY-ROTATION.md](../admin/KEY-ROTATION.md).

## 4. Run the daemon

    systemctl enable --now dmzd          # /run/dmz/dmzd.sock, root only; starts only when /etc/dmz/gateway.yml exists
    dmzd token create admin apply        # for the WebUI and Terraform on a network listener (docs/admin/OBSERVABILITY.md for metrics)

The WebUI is at `/ui/` on the listener (`dmzd serve --listen IP:PORT`, never a wildcard address). Prometheus, Alertmanager and Grafana files are in `/usr/share/dmzd/observability/`.

## Shell completion

Every command-line program prints its own bash completion script: `source <(dmzctl completion bash)` (the same for `dmzd`, `dmz-client`, `dmz-vpn`,
`dmz-mcp`, `dmz-ha-guard`, `dmzd-witness` and `dmzd-webbs`; `dmz-setup --completion bash`). The packages install the scripts under
`/usr/share/bash-completion/completions/`, so a new login shell has them (with the `bash-completion` package; without it the script still works when sourced).

## What the package does not do (yet)

It does not turn on the API listener, create tokens, or install the observability files into Prometheus or Grafana: those depend on your network. Package signing and a repository (so `pacman -S dmzd` works) are not set up; the CI artifacts are installed with `pacman -U`.
