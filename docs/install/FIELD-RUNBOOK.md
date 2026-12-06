# Field runbook: one standalone box under dmzd

The one path for a first field unit: a single box, no HA pair, Arch Linux. Follow it top to bottom. The order is takeover first, then configure (Q-CLI-18): keys, install, `dmzctl takeover`, then the full configuration from the browser. Other pages are background ([INSTALL.md](INSTALL.md), [FIELD-TEST.md](../admin/FIELD-TEST.md), [MAP.md](../admin/MAP.md)).
Everything here runs as root (`sudo`). Anything not on this page is experimental ([MAP.md](../admin/MAP.md)).

## 0. Before you start

- A base-installed Arch box with working networking, and its **console** (physical, or the VM console). Step 3 renames the NICs and changes their configuration; ssh alone is not enough.
- Know the NICs: `ip -br link` shows each MAC. dmzd matches NICs by MAC and renames them (`wan0`, `lan0`).
- At least two ethernet NICs: the WAN (the one with the default route now) and the management LAN. A running docker daemon stops the takeover (`systemctl mask --now docker.service docker.socket`); NetworkManager and netctl are stopped by it.

## 1. Install

Add the testing registry once, then install ([INSTALL-ARCH.md](INSTALL-ARCH.md) has the key step and the fingerprint check):

    # 1. the repository key, once (check the fingerprint before you sign it; do not answer "y" to pacman's key import prompt instead)
    curl -fsS https://git.ashbyte.com/api/packages/Firewallers/arch/repository.key | sudo pacman-key --add -
    sudo pacman-key --finger 22D333108EE6BE1EA7A4A4214480564A7CB251A9      # must print exactly this fingerprint
    sudo pacman-key --lsign-key 22D333108EE6BE1EA7A4A4214480564A7CB251A9
    # 2. the repository, once: two lines at the end of /etc/pacman.conf (keep the default SigLevel; safe to run again)
    grep -q '^\[dmzd-testing\]' /etc/pacman.conf || printf '\n[dmzd-testing]\nServer = https://git.ashbyte.com/api/packages/Firewallers/arch/dmzd-testing/x86_64\n' | sudo tee -a /etc/pacman.conf
    # 3. install
    sudo pacman -Sy dmzd-all

No registry: download the release files, check `SHA256SUMS`, then `sudo pacman -U ./dmzd-keyring-*.pkg.tar.zst ./dmzd-tools-*.pkg.tar.zst ./dmzd-[0-9]*.pkg.tar.zst ./dmzd-features-*.pkg.tar.zst ./dmzd-webbs-*.pkg.tar.zst ./dmzd-all-*.pkg.tar.zst` ([INSTALL.md](INSTALL.md) section 1).
Success: `dmzctl --help` prints. Failure: a pacman signature error means the key step was skipped.

## 2. Switch the journal on

    sudo dmzctl journal on

Every dmzd command and what it ran is now written to `/var/log/dmz/journal/` (no secrets). Do this first, so a failure later can be read back. `dmzctl journal status` says it is on.

## 3. Take over (at the console)

    sudo dmzctl takeover

It asks for the WAN NIC (at a terminal), the management NIC (every NIC but the WAN, with its MAC) and the management address on it (CIDR, e.g. `192.168.10.1/24`), or take them
as flags: `sudo dmzctl takeover --wan enp1s0 --lan enp2s0 --address 192.168.10.1/24`. `--dry-run` prints the configuration and changes nothing.

What it does, in one go: runs the checks of `host check` (a FIX row stops it before anything changes); writes `/etc/dmz/node.yml` (the WAN and the LAN you named, see below) and a minimal `/etc/dmz/dmzd.yml` (the WAN as it
is now, with the DNS servers the box uses now, the management address on `lan0`, ssh and the API open from that LAN, **no DHCP or DNS yet**, so an old firewall can keep serving the LAN); stops what
competes (NetworkManager, systemd-resolved, other DNS/DHCP/firewall services; `--keep UNIT` exempts one); renames the NICs (`wan0`, `lan0`) under a
10-minute dead-man timer; then checks the box for up to 90 s (addresses, default route, gateway, sshd) and **confirms by itself**. A failed check rolls back to the
old network at once and names the check. After the confirm it starts `dmzd` and provisioning mode.

    sudo dmzctl host status           # running, confirmed, rolled-back, failed

Cautious: `--no-auto-confirm` leaves the confirm to you (`sudo dmzctl host confirm` from a second session, inside the window). If the output says
`THE NETWORK WAS NOT RESTORED`, run at the console the commands it lists.

### Naming the WAN and the LAN

dmzd does not assume the NIC that holds the default route is the WAN: a box can reach its upstream through the NIC you mean as the LAN (a management network, a lab), and a wrong guess
would put the firewall's outside on the inside. The default-route NIC is only the **suggestion** offered at the prompt; `--wan NIC` and `--lan NIC` take a name or a MAC address. The takeover writes
the answer to `node.yml` (the two files are described in [TWO-FILES.md](TWO-FILES.md)); the WAN keeps its address, and its gateway stays with its NIC.

    sudo dmzctl takeover --wan ens18 --lan ens19 --address 192.168.10.1/24

If you are connected through the NIC that becomes the LAN (ssh to its old address), the session drops when the network changes. Reconnect to the management address you gave
(`192.168.10.1` above) from the LAN side. If you cannot confirm, the dead-man timer rolls the box back to its old network by itself; nothing needs doing unless the output says
`THE NETWORK WAS NOT RESTORED`. The takeover also suppresses `dhcpcd`, `iwd` and `wpa_supplicant` with the other network managers (R-CLI-68).

## 4. Provisioning mode: get the codes

    sudo dmzctl provision status

It prints the webbs URL (`https://<management address>:8444`), the webbs login and pairing codes, the ssh host key fingerprints and the installer account's
state. The console login message shows the URL and codes too. Provisioning lasts 24 h (`sudo dmzctl provision start --address IP --for 48h` extends it) and survives a reboot (webbs, its opening and the expiry come back).
Only the management network reaches port 8444; nothing opens it on the WAN. The `installer` account (password `dmzd`, console only) exists while provisioning is on.

## 5. Configure in the browser

Open the URL from a machine on the management LAN, log in with the code, and build the configuration (zones, DHCP, DNS, rules; or import an OPNsense/pfSense
`config.xml`). While provisioning is on, the review offers **Apply on this box** (from 2.1.34, R-WEB-73): the daemon applies it under its rollback window,
the page shows the deadline, and **Confirm** on the page writes node.yml and dmzd.yml. webbs holds a token for that and nothing more; it still never writes
`/etc` itself. Or save the file on the box (the page shows where it saved it) and, on the box:

    sudo dmzd-webbs install FILE --replace   # validates it and puts it at /etc/dmz/dmzd.yml, the part that is the same on both nodes (the minimal one is kept in the backup)
    sudo dmzctl apply --check                # what changes
    sudo dmzctl apply                        # through dmzd: arms a rollback timer
    sudo dmzctl confirm                      # within the window, or it rolls back by itself

Secrets are never typed in the browser: the review lists each one as set or not set and names its `sudo dmzctl secret set PATH`; after *Save and install*
the console offers to run them for you (R-WEB-71). An apply with a secret unset says so (a warning for now, R-APPLY-63).

From the CLI instead: edit `/etc/dmz/dmzd.yml`, then `dmzctl validate`, `sudo dmzctl apply --check`, `sudo dmzctl apply`, `sudo dmzctl confirm` (within
the window: **an apply rolls back by itself unless confirmed**).

Terraform instead: `sudo dmzctl provision terraform` writes an apply token (mode 0600) and prints the bootstrap document (endpoint, certificate pin, token file).

## 6. End provisioning, check, reboot

    sudo dmzctl provision off   # webbs, its firewall opening and the installer account go
    dmzctl status               # links, services on one screen
    sudo dmzctl doctor          # defects and warnings; it warns while provisioning is on
    sudo dmzctl test            # the box does what the config says (read-only)
    dmzctl converged            # exit 0: nothing waits, the plan is empty

Then `sudo reboot` and run them again. Success: all pass after the reboot, and the LAN clients get addresses and DNS.

## 7. Change the box later

    sudoedit /etc/dmz/dmzd.yml
    dmzctl validate
    sudo dmzctl apply --check        # what would change; changes nothing
    sudo dmzctl apply                # applies through dmzd, arms a rollback timer (default 5 minutes, `--window MIN`)
    sudo dmzctl confirm              # WITHIN THE WINDOW, from a session that still works

The everyday changes (a port forward, an SNAT, a second WAN address, VIPs, BGP, DHCP relay, DNS names, an assistant over MCP, an OPNsense cutover),
each tested: [FIELD-OPERATIONS.md](../admin/FIELD-OPERATIONS.md).

## 8. When something fails

    sudo dmzctl journal show --since 2h
    sudo dmzctl diag --anonymize --out /root/diag.tar.gz

Save both, with `dmzctl host status` and the files in [FIELD-TEST.md](../admin/FIELD-TEST.md) section 2 (the full capture list). Write the report as `bug_reports/report-NN.md` ([../bug_reports/README.md](../../bug_reports/README.md)). Never put a secret, token or login code in it.
Going back to a confirmed state: `sudo dmzctl restore --last-good` (applied under the rollback window: confirm it with `dmzctl confirm`).
