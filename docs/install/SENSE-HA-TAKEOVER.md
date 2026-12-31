# Replacing an OPNsense or pfSense HA pair with dmzd, one box at a time

The whole way, as one recipe: the *Sense pair running in HA; the **secondary's** hardware becomes a dmzd node, held beside the pair; a test
window or the cutover moves the traffic to it; then the **old primary's** hardware becomes the second dmzd node, which pairs with the first.
Part C is a worked example of a box whose WAN, LAN and HA are **VLANs on one NIC** (a trunk, such as a PCI passthrough 10G NIC), set up
with `dmzctl links` and nothing written by hand ([Q-CLI-28](../decision/Q-CLI-28.md)). Decision: [Q-HA-60](../decision/Q-HA-60.md); the
hold: R-HA-59 ([ha](../spec/ha.md)).

It starts from **installed boxes**: Arch Linux or Debian 13, installed the usual way, with a login and a network the installer gave them
(on a trunk: the installer's VLAN). dmzd replaces that network configuration; you do not write one.

**Needs dmzd 2.5.37 or later** on both boxes: `dmzctl links` and `links role` (R-CLI-120 to R-CLI-124), the pair's HA keys in dmzd.yml (R-CFG-66), the VLAN trunk takeover
(report-180, R-APPLY-66), `links` in node.yml (Q-CFG-17).

**What is proven, and where** (2026-12-29):

| Step | Evidence |
|---|---|
| The secondary held beside the pair, then the cutover by hand (parts A and B) | the field: a dmzd node replaced an OPNsense secondary and took the traffic (2026-12-23) |
| node.yml by `links` with `--no-apply`, then the takeover from the installer's VLAN device with the session on the LAN address (C2, C5) | local KVM bed V34 (the takeover from the OS's own VLAN devices; node.yml there was written as a file) |
| The reboot path of C2: `links` writes dmzd's files, then the takeover keeps the same devices and the session (C2, C5) | local KVM bed V35 (Arch): forwarding off before dmzd, the devices unchanged by the takeover, a reboot |
| `links role` (wan, lan, interface) | unit tests; the same render path as V35 |
| `links` with `--no-apply`, then `links apply --at-boot` and a reboot, from the installed packages (C2's reboot path) | local KVM bed V36 (Debian 13, ifupdown, the .debs) and V37 (Fedora 45, NetworkManager, the .rpms): the manager disabled, the installer's VLAN device gone, forwarding off, both addresses reached |
| Debian 13: the takeover replacing ifupdown on a trunk (C5) | **not yet run on a Debian box or bed** |
| The second node joining the live first one, on a VLAN HA link (C6, C7) | **not yet run end to end**: rehearse it on the bed or a spare box first |

The cutover is by hand today: `dmzctl migrate cutover` and the watcher that follows the *Sense pair's CARP adverts (decided, Q-HA-60 point 2)
are not built.

## The names used here

Fill in your own. The example column is the worked example of part C: the primary carries everything on VLANs of one port, the secondary
has one NIC per network. The example addresses are documentation addresses.

| Placeholder | What | Example |
|---|---|---|
| `<S1>`, `<S2>` | the *Sense primary and secondary | fw0, fw1 |
| `<D1>`, `<D2>` | the dmzd nodes that replace them (same hardware or new) | |
| `<TRUNK>` | `<D1>`'s NIC that carries the VLANs (`ip -br link`) | ens16 |
| `<WAN-VLAN>`, `<LAN-VLAN>` | the VLAN ids `<S1>` used (its export says: `ix0_vlan100`) | 100, 200 |
| `<HA-VLAN>` | the new dmzd HA link between the nodes (the *Sense pair had none: pfsync ran over the LAN); an id of its own | 900 |
| `<S1-WAN-ADDR>`, `<ISP-GW>` | `<S1>`'s own WAN address (not the shared one) and the provider's gateway | 203.0.113.10/29, 203.0.113.9 |
| `<S1-LAN-ADDR>` | `<S1>`'s own LAN address: `<D1>` is reached on it before and after its takeover | 192.168.77.21/24 |
| `<LAN-VIP>` | the shared LAN address (on `<D2>` while `<D1>` is built) | 192.168.77.1 |
| `<D2-WAN>`, `<D2-LAN>`, `<D2-HA>` | `<D2>`'s NICs, one per network | ens18, ens19, ens20 |

The HA link is new: `<D1>` carries it as VLAN `<HA-VLAN>` on the trunk, and `<D2-HA>` must sit on the same layer-2 segment, normally as an
untagged (access) port of that VLAN on the switch or the hypervisor bridge. Make that port before part C.

## Installing dmzd on an installed box

On each box, logged in at its console or over the network the OS installer configured.

**Arch Linux** ([INSTALL-ARCH.md](INSTALL-ARCH.md) explains each step):

    # 1. the repository key, once (check the fingerprint before you sign it; do not answer "y" to pacman's key import prompt instead)
    curl -fsS https://git.ashbyte.com/api/packages/Firewallers/arch/repository.key | sudo pacman-key --add -
    sudo pacman-key --finger 22D333108EE6BE1EA7A4A4214480564A7CB251A9      # must print exactly this fingerprint
    sudo pacman-key --lsign-key 22D333108EE6BE1EA7A4A4214480564A7CB251A9
    # 2. the repository, once: two lines at the end of /etc/pacman.conf (keep the default SigLevel; safe to run again)
    grep -q '^\[dmzd-testing\]' /etc/pacman.conf || printf '\n[dmzd-testing]\nServer = https://git.ashbyte.com/api/packages/Firewallers/arch/dmzd-testing/x86_64\n' | sudo tee -a /etc/pacman.conf
    # 3. install
    sudo pacman -Sy dmzd-all

**Debian 13** ([INSTALL-OTHER.md](INSTALL-OTHER.md) explains each step):

    sudo apt-get install -y curl ca-certificates gpg
    sudo install -d -m 755 /etc/apt/keyrings
    curl -fsS https://git.ashbyte.com/api/packages/Firewallers/debian/repository.key | sudo gpg --dearmor -o /etc/apt/keyrings/dmzd-testing.gpg
    gpg --show-keys /etc/apt/keyrings/dmzd-testing.gpg      # must show 706BC5A7659DEFD0DA6DF4DF356ECF7B7C6A8AA4
    echo "deb [signed-by=/etc/apt/keyrings/dmzd-testing.gpg] https://git.ashbyte.com/api/packages/Firewallers/debian dmzd-testing main" \
      | sudo tee /etc/apt/sources.list.d/dmzd-testing.list
    sudo apt-get update && sudo apt-get install -y dmzd dmzd-features

Check: `dmzctl --version` says 2.5.37 or later on both boxes (a testing build until 2.5.37 is published).

Take both exports first: System > Configuration > Backups on `<S1>` and on `<S2>`. Keep them off the repository and off shared drives: they
hold the network and secrets.

## Why the dmzd node cannot simply join the *Sense pair

*Sense shares addresses with CARP, dmzd with VRRP (keepalived). They use the same IP protocol, multicast address and virtual-MAC range, but
neither can read the other's adverts, and state sync is pfsync on one side, conntrackd on the other. A dmzd node with the shared addresses
configured and **not held** would hear no master it understands, make itself master and answer for the same addresses as the *Sense primary.
The migrator copies the CARP VHID into `ha.vrid`, so it would also collide on the same id. Hence the hold, from before the takeover.

## Part A. The secondary: `<S2>` becomes `<D2>`, held

### A1. The box

dmzd installed as above. It keeps the management address its OS installer gave it until the takeover. Its NICs are on the same segments as
`<S2>`'s; it must see every segment that carries a CARP address.

### A2. Convert `<S2>`'s export

    dmzctl migrate opnsense --in s2-config.xml --out /root/mig --node b \
        --nic <D2-WAN>=wan --nic <D2-LAN>=lan --nic <D2-HA>=ha

`--nic` says which of this box's NICs takes which role (`wan`, `lan`, `ha` or a zone's name); the file finds each NIC by its name, **no MAC
is typed** (R-MIG-26). `--node b` makes this file the pair's secondary. The CARP addresses become `ha.vip` with their VHIDs as `ha.vrid`
(R-MIG-8).

The command prints an address table. For this recipe use **`gateway.yml`**: it carries `<S2>`'s own addresses (*duplicate of the *Sense
box*), which are free once `<S2>` is off. Read `/root/mig/migration-report.md`: BY HAND rows are not carried over
([MIGRATE-CHECK.md](../admin/MIGRATE-CHECK.md)).

### A3. Install the file, as the two files

    install -m 0640 /root/mig/gateway.yml /etc/dmz/gateway.yml
    dmzctl migrate split            # node.yml (hostname, links, wan, lan, ha) and dmzd.yml (everything else)
    dmzctl validate

**DHCP off until the test window.** The hold keeps the shared addresses offline; it does not stop DHCP. While `<S1>` serves DHCP, set in
dmzd.yml, for every zone:

    zones:
      lan0:
        dhcp:
          enabled: false      # the range and reservations stay for the test window

**BGP:** if `<S2>` had its own BGP session the neighbour still expects it; if not, leave `routing.bgp` out until part C.

### A4. Secrets

    dmzctl secret check             # lists the files the configuration needs
    dmzctl secret generate <PATH>   # for each file it lists as missing, at the path it names

These become the pair's secrets: part C copies them to `<D1>`.

### A5. Hold, then take over

`<S2>` must be **off** now (its own addresses move to `<D2>`). From the console, or an ssh session on an address that stays:

    dmzctl ha hold on               # before anything starts: keepalived starts in FAULT, no shared address
    dmzctl host takeover --rename-links

Check from a **second** ssh session that the box answers, then confirm with **`dmzctl host confirm`** (not `dmzctl confirm`, which confirms
an apply). Without it the box goes back to its previous network management when the window ends. Then:

    dmzctl ha status                # "hold ON"; VRRP FAULT
    ip -br addr                     # <S2>'s own addresses, no CARP address
    dmzctl doctor                   # ha.vrrp: "VRRP FAULT on purpose: held"
    dmzctl migrate check --sense s2-config.xml

The node routes nothing for the clients yet (they use `<S1>`'s shared addresses), but it is up on its own addresses: look at its rules, its
routes, its BGP session. It can stay like this for days.

## Part B. The test window and the cutover (by hand)

### B1. The way back, before the window

On *Sense, Interfaces > Virtual IPs > Status, **Temporarily Disable CARP** (or pause the pfSense box) releases the shared addresses;
enabling CARP again (or resuming) takes them back. A *Sense node in **persistent CARP maintenance** still advertises and still holds the
addresses when it is alone: that is not letting go.

### B2. The window, in this order

1. `<S1>`: **Temporarily Disable CARP** (or pause it). From another host, nothing answers for a shared address: `arping -c 3 <VIP>`.
2. `<D2>`: DHCP on, under the confirm window: `dhcp.enabled: true` in each zone, `dmzctl apply`, `dmzctl confirm`.
3. `<D2>`: `dmzctl ha hold off` (type the host name). keepalived hears no VRRP peer and takes the shared addresses within seconds:
   `dmzctl ha status` says MASTER, `ip -br addr` shows the VIPs.
4. Test what you came to test: clients, routing, port forwards, VPNs, BGP. If a client network behind a router gets no route, check that
   the zone's `remote_networks` covers it.
5. If flows break at the switch: `systemctl restart conntrackd` on `<D2>` once.

**Going back**, in order: `dmzctl ha hold on` on `<D2>` first (the addresses leave at once), DHCP off (apply, confirm), then enable CARP on
`<S1>` (or resume it). Enabling CARP while `<D2>` still holds the addresses puts two masters on the segment.

**Keeping it** (the cutover): leave `<D2>` as it is after step 4 and power `<S1>` off. `<D2>` now serves alone, and `ha status` says
`failover NOT ready` (no peer) until part C. That is expected.

## Part C. The old primary: `<S1>` becomes `<D1>`, on a VLAN trunk (worked example)

`<S1>` is off; `<D2>` carries the traffic. `<D1>` takes `<S1>`'s own addresses, so `<S1>` must stay off. The example: one NIC `ens16`, the
WAN on VLAN 100, the LAN on VLAN 200, the new HA link on VLAN 900.

### C1. The box

`<D1>` is installed (Arch or Debian) with dmzd ([above](#installing-dmzd-on-an-installed-box)). Its installer reached the network on one
VLAN, usually the LAN's, with `<S1>`'s own LAN address (`192.168.77.21/24`, free since `<S1>` is off) on a device such as `ens16.200`.
That network stays as it is until the takeover (C5): you log in on it, and C3 fetches files over it.

node.yml is built first, on its own (C2); the pair's shared part, dmzd.yml, comes from `<D2>` with the HA part (C3). If a dmzd.yml is
already in `/etc/dmz`, put it aside until C3: its HA settings need node.yml's `ha:`, which C2 does not write.

    sudo mv /etc/dmz/dmzd.yml /root/dmzd.yml.before 2>/dev/null; true

### C2. The VLANs and the addresses, by command

Everything here takes `--no-apply`: node.yml gets the links, the roles and the addresses, and **nothing on the network changes**. No
address, the WAN's included, answers before the firewall exists: the takeover (C5) brings the network and the firewall up together.

The trunk and its three VLANs; the NIC is declared by its own name, no MAC is typed:

    sudo dmzctl links add vlan wan0 --on ens16 --id 100 --no-apply
    sudo dmzctl links add vlan lan0 --on ens16 --id 200 --no-apply
    sudo dmzctl links add vlan ha0  --on ens16 --id 900 --no-apply

The roles, with `<S1>`'s own addresses (the shared addresses stay on `<D2>`). The LAN address is the one you are logged in on: the
takeover moves your session from the installer's `ens16.200` to dmzd's `lan0` only because `lan0` carries the same address (R-APPLY-66):

    sudo dmzctl links role lan0 lan --address 192.168.77.21/24 --no-apply
    sudo dmzctl links role wan0 wan --address 203.0.113.10/29 --gateway 203.0.113.9 --no-apply     # or --dhcp

    sudo dmzctl links               # the four links; lan0 "absent" is right: the installer's ens16.200 holds VLAN 200 until C5
    cat /etc/dmz/node.yml           # hostname (from /etc/hostname), links, wan, lan

**On the box's own files before the takeover (instead).** Without `--no-apply` each command writes dmzd's networkd files at once; a
reboot then puts the box on them alone (owner, 2026-12-29: "we can accept a reboot as the takeover step for these"). `links` names an
installer's VLAN device that holds an id (`VLAN 200 on ens16 is held by ens16.200`) and another network manager that holds the links
(NetworkManager, Debian's ifupdown, netplan: then `sudo dmzctl links apply --at-boot` before the reboot). After that reboot every address
answers, the WAN's included, with no firewall until C5 (sshd is what listens): keep that window short.

### C3. The pair's part, and this node's HA link

The pair's shared settings are `<D2>`'s dmzd.yml: the firewall, NAT, the zones (each zone's DHCP, domain, DNS, `remote_networks`, R-CFG-67),
and under `ha_shared:` the VIPs, the VRRP id and the secret files (R-CFG-66). This node adds only its own side: its attachment to each zone (the
LAN link and its address there, from C2), its HA link, its address there, its peer, its place in the pair.

On `<D2>`, once:

    sudo dmzctl links legacy        # if its dmzd.yml still holds links: (split before 2.5.31): it says --move, run that
    sudo dmzctl migrate split       # split before 2.5.37: its VIPs move to dmzd.yml's ha_shared, its zones' settings to zones; "nothing to move" otherwise

Then on `<D1>`:

    sudo scp root@<D2>:/etc/dmz/dmzd.yml /etc/dmz/dmzd.yml
    sudo dmzctl links role ha0 ha --address 192.168.255.1/30 --peer 192.168.255.2 --as primary --no-apply
    sudo dmzctl validate

- `ha0` is the HA VLAN of C2 (900): an id of its own, not the LAN's, not the WAN's. The two addresses are the HA link's /30: this node's and
  `<D2>`'s (`ha.interface.address` in `<D2>`'s node.yml is the peer).
- `--as primary`: `<D2>` replaced the old secondary, so this node is the primary.
- `links role` says what is still missing (`no shared HA addresses` until dmzd.yml has `ha_shared`), and writes node.yml either way.
- Each zone in dmzd.yml's `zones:` needs a `lan` entry of the same name in this node.yml (C2's `lan0`): on an HA node a zone this node does not
  attach is refused (`zone NAME is defined in zones but this node has no lan entry named NAME`), since both nodes serve every zone.
- `validate` checks the two together. This node's own LAN address must lie outside the DHCP range of dmzd.yml (`lan.dhcp.range: contains
  lan.address`): `<S1>`'s own LAN address was, so `sudo dmzctl links role lan0 lan --address ... --no-apply` puts it back if C2 used another.
- Check that dmzd.yml's `lan_to_local` has `ssh` (it is how you log in after the takeover) and that `routing` accepts `<D1>`'s address
  (the BGP neighbours accepted `<S1>`'s, which it now has).

### C4. The pair's secrets, byte for byte

    dmzctl secret check             # on <D2>: the files of the pair (ha_shared's auth_pass_file, sync_key_file)
    scp -p root@<D2>:<each of those paths> <the same path>      # on <D1>, one per file
    dmzctl secret check             # on <D1>: every file present, mode 0600

At least the VRRP password and the sync key. Copy the files, never retype them: a secret with an extra newline is another secret.

### C5. Hold, then take over (the session stays)

From an ssh session on `192.168.77.21` (the installer's network):

    sudo dmzctl ha hold on
    sudo dmzctl host takeover

The takeover stops what competes (Debian's ifupdown, NetworkManager, netplan: R-CLI-68), replaces the installer's `ens16.200` with dmzd's
`lan0` (the same VLAN id and address, so your session goes on: bed V34), brings up `wan0` and `ha0` with their addresses, loads the
firewall and turns forwarding on, all under the dead-man timer. With the reboot path of C2 the devices are dmzd's already and are kept as
they are (bed V35). Check from a **second** session (`ssh 192.168.77.21`), then:

    sudo dmzctl host confirm
    sudo dmzctl ha status           # hold ON, FAULT
    ip -d -br link                  # wan0@ens16, lan0@ens16, ha0@ens16
    ping -c 3 <D2's HA address>     # over the HA VLAN

If you do not confirm, or a check fails, the takeover rolls back by itself to the state before it.

### C6. Pair the two nodes

On both nodes at about the same time, each with its guard stopped while pairing:

    systemctl stop dmz-ha-guard
    dmzctl ha pair                  # the six-digit codes must be equal on both consoles; answer y only then
    systemctl start dmz-ha-guard

Then, on both:

    dmzctl ha status                # <D2>: MASTER, peer seen; <D1>: hold ON, peer seen
    dmzctl doctor

### C7. Release `<D1>` (a short window)

    dmzctl ha hold off              # on <D1>; type its host name

`<D1>` is the primary (priority 150): with preempt it takes the shared addresses from `<D2>` within seconds. Flows move through conntrackd's
sync; if some break, `systemctl restart conntrackd` on the new master once. Both nodes then say `failover ready`:

    dmzctl ha status                # on both
    dmzctl converged                # exit 0
    dmzctl migrate check --sense s1-config.xml     # on <D1>

`dmzctl ha swap` (the roles exchanged on both nodes) is decided and not built: the roles stay as the hardware had them, which is what this
recipe wants.

### C8. Afterwards

- `/var/lib/dmz/links-aside/` holds what `links` put aside (the installer's networkd files, netplan's YAML), `/root/dmzd.yml.before` an
  earlier dmzd.yml, and `<D2>`'s `/etc/dmz/*.bak-DATE` its files before `migrate split`: delete them once the pair runs.
- Keep the exports and the conversions off shared drives.

**A management VLAN of its own** (neither WAN nor LAN): `sudo dmzctl links add vlan mgmt0 --on ens16 --id <ID>` and
`sudo dmzctl links role mgmt0 interface --address <ADDR>`. It is a plain interface: after the takeover it admits nothing new (R-FW-51), so
log in on the LAN address.

## Rolling back

| After | Undo with |
|---|---|
| A2 to A4, C4 | nothing changed on the network; delete the files |
| C3 | `sudo cp /etc/dmz/node.yml.bak /etc/dmz/node.yml` (the node.yml before `links role ... ha`) and remove dmzd.yml: nothing on the network changed |
| C2 | nothing changed on the network (`--no-apply`); `sudo dmzctl links rm` and `links role` change node.yml again |
| A5, C5 (not confirmed) | the timer rolls the takeover back by itself; `dmzctl host rollback` does it now |
| A5, C5 (confirmed) | `dmzctl restore --last-good` from the console |
| B2 | the "Going back" order above |
| C6 | `dmzctl ha pair` again re-pairs; `/var/lib/dmz/ha/pair.log` has every change |
| C7 | `dmzctl ha hold on` on `<D1>`: the addresses go back to `<D2>` |

## Not built yet (Q-HA-60)

- `dmzctl migrate cutover`: part B as one command, refused while held.
- Following the *Sense pair: take the addresses when its CARP adverts stop, give them back when they return (decided, point 2).
- The hold stopping DHCP and BGP announcements by itself (A3 is the manual stand-in).
- `dmzctl ha swap`.
- The pair sync carrying `ha_shared` (R-CFG-66): a VIP change made on one node by hand is copied to the other with its dmzd.yml.
- A management address that stays open for new logins (R-NET-14, endpoints).
