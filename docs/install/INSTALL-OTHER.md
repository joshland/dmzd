# dmzd-tools on Debian, Ubuntu, Fedora, CentOS Stream and RHEL

`dmzd-tools` is the workstation side of dmzd: `dmzctl`, `dmz-mcp` (the MCP server, [admin/MCP.md](../admin/MCP.md)), their bash completions,
the docs and the `dmzd-gateway` skill. On these distributions it is built from the static binaries, so one package fits every release
(amd64 and arm64). The firewall runs Arch ([INSTALL.md](INSTALL.md)), Fedora (Q-FED-1) or Debian 13 (Q-PKG-9): the daemon for Fedora is
[below](#the-daemon-on-fedora), for Debian 13 [after it](#the-daemon-on-debian-13); there is no daemon package for Ubuntu, Debian 12, CentOS or RHEL.

**Channel.** Only `dmzd-testing` exists so far: every push to master builds it, and CI installs it on Debian 13 and 12, Ubuntu 24.04, Fedora 43
and CentOS Stream 9 before it counts (`.forgejo/workflows/testing.yml`, jobs `tools-testing` and `tools-install`). There is no stable channel
for these packages yet.

**Trust.** Each registry signs its own index with its own key (not the Arch key); the index carries every package's checksum. The packages
themselves are not signed, so the dnf repository checks the index (`repo_gpgcheck=1`) and not the package (`gpgcheck=0`), as apt does. Check the fingerprint before you trust it:

| Registry | Fingerprint |
|---|---|
| Debian (apt) | `706BC5A7659DEFD0DA6DF4DF356ECF7B7C6A8AA4` |
| RPM (dnf) | `B926EB9AD7F790632467930577FF839B0B7E94C2` |

## Debian and Ubuntu

`tools/dmzd-setup-debian.sh` does the steps below on the box (key fingerprint checked first; `--testing` for this channel, `--package dmzd-witness`
for a lease witness, `--dry-run` to see them); CI runs it on Debian 13 and Ubuntu 24.04 (`testing.yml`, job `debian-setup-script`). By hand:

    sudo apt-get install -y curl ca-certificates gpg
    sudo install -d -m 755 /etc/apt/keyrings
    curl -fsS https://git.ashbyte.com/api/packages/Firewallers/debian/repository.key | sudo gpg --dearmor -o /etc/apt/keyrings/dmzd-testing.gpg
    gpg --show-keys /etc/apt/keyrings/dmzd-testing.gpg      # must show 706BC5A7659DEFD0DA6DF4DF356ECF7B7C6A8AA4
    echo "deb [signed-by=/etc/apt/keyrings/dmzd-testing.gpg] https://git.ashbyte.com/api/packages/Firewallers/debian dmzd-testing main" \
      | sudo tee /etc/apt/sources.list.d/dmzd-testing.list
    sudo apt-get update && sudo apt-get install -y dmzd-tools

## Fedora, CentOS Stream and RHEL

    curl -fsS https://git.ashbyte.com/api/packages/Firewallers/rpm/repository.key | gpg --show-keys   # must show B926EB9AD7F790632467930577FF839B0B7E94C2
    sudo rpm --import https://git.ashbyte.com/api/packages/Firewallers/rpm/repository.key
    printf '[dmzd-testing]\nname=dmzd-testing\nbaseurl=https://git.ashbyte.com/api/packages/Firewallers/rpm/dmzd-testing\nenabled=1\ngpgcheck=0\nrepo_gpgcheck=1\ngpgkey=https://git.ashbyte.com/api/packages/Firewallers/rpm/repository.key\n' \
      | sudo tee /etc/yum.repos.d/dmzd-testing.repo
    sudo dnf install -y dmzd-tools

## The daemon on Fedora

Fedora 43, amd64, testing channel only. With the repository added as above:

    sudo dnf install -y dmzd dmzd-features    # dmzd pulls dmzd-tools; dmzd-features every feature's packages (Kea, dnsdist, keepalived, bird, ...)

The packages are built in fedora:43 on every push to master and installed on a clean Fedora 43 by CI before they count (`testing.yml`, jobs
`fedora-testing` and `fedora-install`). Then go on as on Arch from the first configuration ([INSTALL.md](INSTALL.md), [BOOTSTRAP.md](BOOTSTRAP.md)):
`dmzctl host takeover` installs systemd-networkd's configuration and masks NetworkManager (Q-FED-4). On Fedora, DNS is dnsdist forwarding to the
upstream servers, without Knot Resolver (R-DNS-31, Q-FED-3); SELinux: the `dmzd-selinux` package (installed with dmzd where the targeted policy is) runs the daemon in its own
domain `dmzd_t` (R-SEC-49); a single node and a VIP pair (pairing, failover, takeback, DHCP) are tested enforcing. VPN, IPsec and BGP
are not yet proven under it: on a node that uses one of them, `semanage permissive -a dmzd_t` keeps dmzd unconfined and the rest of the system
enforcing until they are.

## The daemon on Debian 13

Debian 13 (trixie), amd64, testing channel only. With the repository added as [above](#debian-and-ubuntu):

    sudo apt-get install -y dmzd dmzd-features    # dmzd pulls dmzd-tools; dmzd-features every feature's packages (Kea, dnsdist, keepalived, bird2, ...)

The packages are built in debian:trixie on every push to master and installed on a clean Debian 13 by CI before they count (`testing.yml`, jobs
`debian-testing` and `debian-install`). Then go on as on Arch from the first configuration ([INSTALL.md](INSTALL.md), [BOOTSTRAP.md](BOOTSTRAP.md)):
`dmzctl host adopt --write`, then `dmzctl host takeover` from the console (`--rename-links` renames the NICs to the configuration's names now). What
differs on Debian ([dev/DEBIAN-PLAN.md](../dev/DEBIAN-PLAN.md)):

- DNS is dnsdist forwarding to the upstream servers, without Knot Resolver (R-DNS-31, Q-PKG-9 2A): set `dns.upstream.servers`.
- The takeover disables ifupdown (`networking.service`, never stopped), moves netplan's YAML aside and turns cloud-init's network stage off; the rollback
  puts them back (R-CLI-68).
- AppArmor: dmzd adds its lines to the local files of Kea's and chrony's profiles (R-SEC-50), and the package loads dmzd's own profile in complain mode
  (R-SEC-51): nothing is refused, what it does not name is logged (`journalctl -k | grep 'profile="dmzd"'`).
- Installing chrony removes systemd-timesyncd (Debian's packages conflict).
- HA pairs: `dmzctl ha add` on Debian is by hand for now (Q-PKG-9 5A).

## Then

    dmzctl --version && dmz-mcp --version

Updates come with the system's own updates (`apt upgrade`, `dnf upgrade`). For the MCP server, go on with [admin/MCP.md](../admin/MCP.md) from
*Configure it*. The Claude Code skill: `ln -s /usr/share/dmzd-tools/skills/dmzd-gateway ~/.claude/skills/`.

**Without the repository.** The release's static tarball has the same `dmzctl` and `dmz-mcp`: copy them to `/usr/local/bin` and install
`openssh-client` (Debian, Ubuntu) or `openssh-clients` (Fedora, CentOS, RHEL).

## The lease witness on a small Debian box (a Raspberry Pi, a VM)

The same repository carries `dmzd-witness` (amd64, arm64, armhf), the lease witness of a shared-WAN pair (docs/admin/WITNESS.md). With the repository added as above:

    sudo apt-get install -y dmzd-witness

It installs the binary and its unit and enables nothing; the setup (the pair's witness key, `/etc/dmz/witness.env`, `systemctl enable --now dmzd-witness`) is in [admin/WITNESS.md](../admin/WITNESS.md), *Set it up*. It conflicts with `dmzd`.
