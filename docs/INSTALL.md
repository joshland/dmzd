# Installing dmzd on Arch Linux

In a hurry: [QUICKSTART.md](QUICKSTART.md).

Arch Linux is the only supported platform. Start from a base install with working networking and SSH.

## 1. Get the packages

Released builds are downloadable from the Firewallers organization (release attachments, the Arch registry, the generic registry: [RELEASING.md](RELEASING.md), [CI.md](CI.md)). CI also builds them (`.forgejo/workflows/build-packages.yml`, runner git-ci-0): the artifact `dmzd-arch` holds `dmzd`, `dmzd-features`, `terraform-provider-dmz` and `SHA256SUMS`. Or build them yourself:

    git clone https://git.ashbyte.com/Firewallers/dmzd && cd dmzd/packaging/arch && makepkg -s      # or: packaging/build.sh arch (in a container)

## 2. Install

    pacman -U dmzd-*.pkg.tar.zst dmzd-features-*.pkg.tar.zst

`dmzd` brings the programs (`dmzd`, `dmzctl`, `dmz-setup`, `dmz-client`, `dmz-vpn`, `dmz-ha-guard`, `dmzd-witness`) and the units. `dmzd-features` pulls in every feature dependency (Kea, dnsdist, Knot Resolver, keepalived,
bird, radvd, dhcpcd, ...); install only `dmzd` if you want a subset, and the apply installs what the configuration needs.
`terraform-provider-dmz` is for the workstation Terraform runs on, not for the firewall.

On a road-warrior machine of an HA pair, `systemctl enable --now dmz-client-watch@<tunnel>` runs `dmz-client watch <tunnel>`: after a failover the client does not start a new handshake by itself, and the watchdog restarts a stalled one within about 30 s (Q-HA-7; `--threshold` and `--interval` change the timing).

## 3. Hand the interfaces to dmzd

On the box, as root, ideally on its console (or with a second SSH session open):

    dmzctl host check                what stands in the way
    dmzctl host adopt --write        a draft /etc/dmz/gateway.yml from the network the box has now
    $EDITOR /etc/dmz/gateway.yml     review it: the WAN keeps its address (DHCP stays DHCP), the next NIC becomes the LAN
    dmzctl validate
    dmzctl host takeover             stops NetworkManager, starts systemd-networkd, applies the config
    dmzctl host confirm              within 10 minutes (`--window` changes it): keeps it and masks NetworkManager

- `adopt` only reads the box. It keeps your SSH session reachable: if you are logged in over the WAN-side NIC, `wan_to_local` keeps `ssh`. With one NIC it writes a placeholder LAN section that does not validate until you give it the second NIC's MAC.
- `takeover` arms a timer first. If anything fails, or you do not confirm in time, the box goes back to NetworkManager by itself (`/usr/lib/dmz/takeover-rollback.sh`).
- `dmzctl host check` lists what is left to fix: NetworkManager or netctl active, a missing tool, a docker daemon (it installs firewall rules of its own; on a firewall run `systemctl mask --now docker.service docker.socket`).

Instead of the three commands above, `dmzctl bootstrap` does them in order and goes on for an HA pair: [BOOTSTRAP.md](BOOTSTRAP.md). Two nodes: [HA-SETUP.md](HA-SETUP.md); changing a secret or key
later: [KEY-ROTATION.md](KEY-ROTATION.md).

## 4. Run the daemon

    systemctl enable --now dmzd          # /run/dmz/dmzd.sock, root only; starts only when /etc/dmz/gateway.yml exists
    dmzd token create admin apply        # for the WebUI and Terraform on a network listener (docs/OBSERVABILITY.md for metrics)

The WebUI is at `/ui/` on the listener (`dmzd serve --listen IP:PORT`, never a wildcard address). Prometheus, Alertmanager and Grafana files are in `/usr/share/dmzd/observability/`.

## What the package does not do (yet)

It does not turn on the API listener, create tokens, or install the observability files into Prometheus or Grafana: those depend on your network. Package signing and a repository (so `pacman -S dmzd` works) are not set up; the CI artifacts are installed with `pacman -U`.
