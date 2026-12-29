# Replacing an OPNsense or pfSense HA pair with dmzd, one box at a time

The whole way, as one recipe: the *Sense pair running in HA; the **secondary's** hardware becomes a dmzd node, held beside the pair; a test
window or the cutover moves the traffic to it; then the **old primary's** hardware becomes the second dmzd node, which pairs with the first.
It covers a box whose WAN, LAN and HA are **VLANs on one NIC** (a trunk, such as a PCI passthrough 10G NIC), on Arch Linux. Decision:
[Q-HA-60](../decision/Q-HA-60.md); the hold: R-HA-59 ([ha](../spec/ha.md)).

**Needs dmzd 2.5.34 or later** on both boxes (`pacman -Q dmzd`): the VLAN trunk takeover (report-180, R-APPLY-66), the trunk named as its NIC
and `--mgmt-vlan` (R-MIG-27), and `links` in node.yml (Q-CFG-17).

**What is proven, and where** (2026-12-28):

| Step | Evidence |
|---|---|
| The secondary held beside the pair, then the cutover by hand (parts A and B) | the field: a dmzd node replaced an OPNsense secondary and took the traffic (2026-12-23) |
| The takeover of a box whose networks are VLANs on one NIC, with the admin's session on one of those VLANs kept (part C, step C5) | local KVM bed V34: confirm, the session, a reboot, and a failed takeover that rolls back to the OS's own VLANs |
| The hold (`ha hold`) | local bed V33 |
| The second node joining the live first one, on a VLAN HA link (part C, steps C6 and C7) | **not yet run end to end**: rehearse it on the bed or a spare box first |

The cutover is by hand today: `dmzctl migrate cutover` and the watcher that follows the *Sense pair's CARP adverts (decided, Q-HA-60 point 2)
are not built.

## The names used here

Fill in your own. The example column is the shape this recipe was written for: the primary carries everything on VLANs of one port, the
secondary has one NIC per network.

| Placeholder | What | Example |
|---|---|---|
| `<S1>`, `<S2>` | the *Sense primary and secondary | fw0, fw1 |
| `<D1>`, `<D2>` | the dmzd nodes that replace them (same hardware or new) | |
| `<TRUNK>` | `<D1>`'s NIC that carries the VLANs (`ip -br link`) | ens16 |
| `<WAN-VLAN>`, `<LAN-VLAN>` | the VLAN ids `<S1>` used (its export says: `ix0_vlan100`) | 100, 200 |
| `<S1-LAN-ADDR>` | `<S1>`'s own LAN address (not the shared one): `<D1>` is reached on it before and after its takeover | 192.168.77.21/24 |
| `<HA-VLAN>` | the new dmzd HA link between the nodes (the *Sense pair had none: pfsync ran over the LAN); an id of its own | 900 |
| `<D2-WAN>`, `<D2-LAN>`, `<D2-HA>` | `<D2>`'s NICs, one per network | ens18, ens19, ens20 |

The HA link is new: `<D1>` carries it as VLAN `<HA-VLAN>` on the trunk, and `<D2-HA>` must sit on the same layer-2 segment, normally as an
untagged (access) port of that VLAN on the switch or the hypervisor bridge. Make that port before part C.

## Why the dmzd node cannot simply join the *Sense pair

*Sense shares addresses with CARP, dmzd with VRRP (keepalived). They use the same IP protocol, multicast address and virtual-MAC range, but
neither can read the other's adverts, and state sync is pfsync on one side, conntrackd on the other. A dmzd node with the shared addresses
configured and **not held** would hear no master it understands, make itself master and answer for the same addresses as the *Sense primary.
The migrator copies the CARP VHID into `ha.vrid`, so it would also collide on the same id. Hence the hold, from before the takeover.

## Part A. The secondary: `<S2>` becomes `<D2>`, held

### A1. The box

Arch Linux, then the dmzd packages ([INSTALL-ARCH.md](INSTALL-ARCH.md) explains each step):

    # 1. the repository key, once (check the fingerprint before you sign it; do not answer "y" to pacman's key import prompt instead)
    curl -fsS https://git.ashbyte.com/api/packages/Firewallers/arch/repository.key | sudo pacman-key --add -
    sudo pacman-key --finger 22D333108EE6BE1EA7A4A4214480564A7CB251A9      # must print exactly this fingerprint
    sudo pacman-key --lsign-key 22D333108EE6BE1EA7A4A4214480564A7CB251A9
    # 2. the repository, once: two lines at the end of /etc/pacman.conf (keep the default SigLevel; safe to run again)
    grep -q '^\[dmzd-testing\]' /etc/pacman.conf || printf '\n[dmzd-testing]\nServer = https://git.ashbyte.com/api/packages/Firewallers/arch/dmzd-testing/x86_64\n' | sudo tee -a /etc/pacman.conf
    # 3. install
    sudo pacman -Sy dmzd-all

Give it a
management address of its own by any means Arch offers (a networkd `.network` file on one NIC is enough). Its NICs are on the same segments
as `<S2>`'s; it must see every segment that carries a CARP address.

Take both exports first: System > Configuration > Backups on `<S1>` and on `<S2>`. Keep them off the repository and off shared drives: they
hold the network and secrets.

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

## Part C. The old primary: `<S1>` becomes `<D1>`, on a VLAN trunk

`<S1>` is off; `<D2>` carries the traffic. `<D1>` takes `<S1>`'s own addresses, so `<S1>` must stay off.

### C1. Bring up Arch on the trunk: the LAN VLAN, with `<S1>`'s LAN address

Install Arch and dmzd as in A1. Before dmzd, reach the box on **one** VLAN: the one you manage it from. Here that is the LAN VLAN, with
`<S1>`'s own LAN address (`<S1-LAN-ADDR>`, free since `<S1>` is off; the shared LAN address is on `<D2>`). Do not configure the WAN VLAN
here: dmzd makes it in C5, and `<S1>`'s WAN address would answer on the wire before the takeover. Three networkd files (their names sort
after dmzd's `10-dmz-*` files, so dmzd's win at the takeover):

    # /etc/systemd/network/50-trunk.network
    [Match]
    Name=<TRUNK>
    [Network]
    VLAN=<TRUNK>.<LAN-VLAN>
    LinkLocalAddressing=no

    # /etc/systemd/network/50-lan.netdev
    [NetDev]
    Name=<TRUNK>.<LAN-VLAN>
    Kind=vlan
    [VLAN]
    Id=<LAN-VLAN>

    # /etc/systemd/network/51-lan.network
    [Match]
    Name=<TRUNK>.<LAN-VLAN>
    [Network]
    Address=<S1-LAN-ADDR>
    Gateway=<the shared LAN address, on <D2>: the box reaches the internet through it for the packages>
    DNS=<the shared LAN address, or another resolver>

    systemctl enable --now systemd-networkd systemd-resolved
    ip -br addr                     # <TRUNK>.<LAN-VLAN> with <S1-LAN-ADDR>

Install dmzd over that address, as in A1 (the key, the repository, `sudo pacman -Sy dmzd-all`).

Use exactly `<S1>`'s LAN address: the takeover moves your session onto dmzd's `lan0` only because `lan0` carries the address the session
arrived on (R-APPLY-66). Another address on that VLAN would be refused at the takeover (the apply will not cut the session) unless it is
also in the file.

**If you manage the box on a VLAN of its own** (a management network that is neither WAN nor LAN), put that VLAN and address in these files
instead, and add `--mgmt-vlan <MGMT-VLAN>=<MGMT-ADDR>` in C2: the file then keeps it as `mgmt0`, a plain interface (R-MIG-27). The takeover
moves the session onto `mgmt0` the same way, but afterwards `mgmt0` admits nothing **new** (R-FW-51): log in on the LAN address, and
remove `mgmt0` from node.yml when you no longer need it.

### C2. Convert `<S1>`'s export

    dmzctl migrate opnsense --in s1-config.xml --out /root/mig --node a \
        --nic <TRUNK>=wan --nic <TRUNK>=lan --ha-vlan <HA-VLAN>

- One NIC for both roles: the export carried them as VLANs on one port (`ix0_vlan<WAN-VLAN>`, `ix0_vlan<LAN-VLAN>`). The file declares
  the trunk **named as the NIC** (`- name: <TRUNK>`, `match: {name: <TRUNK>}`), so the takeover renames nothing (a rename takes the NIC
  down, and every VLAN on it, your session included), and `wan0`, `lan0` as VLANs on it.
- `--ha-vlan` adds `ha0`, VLAN `<HA-VLAN>` on the same NIC, as the HA link. It must be a VLAN id of its own: not the LAN's, not the WAN's.
- `--node a` makes it the primary, with `<D2>` as its peer.
- Check that `lan.to_local` has `ssh` (the migrator takes it from `<S1>`'s rules, Q-MIG-6): that is how you log in after the takeover.

`gateway.yml validates` is the last line. Its `links` section, for the example:

    links:
    - {name: ens16, kind: ethernet, match: {name: ens16}}
    - {name: wan0, kind: vlan, parent: ens16, id: 100}
    - {name: lan0, kind: vlan, parent: ens16, id: 200}
    - {name: ha0, kind: vlan, parent: ens16, id: 900}

### C3. node.yml from the conversion, dmzd.yml from `<D2>`

`<D1>`'s own part is the conversion's node part; the shared part is the one `<D2>` runs now, with everything you fixed since part A.

    install -m 0640 /root/mig/gateway.yml /etc/dmz/gateway.yml
    dmzctl migrate split                                    # node.yml and dmzd.yml from the conversion
    scp root@<D2>:/etc/dmz/dmzd.yml /etc/dmz/dmzd.yml       # replace the shared part with the pair's
    dmzctl validate

`links` live in node.yml (2.5.31 and later): each node has its own NICs, and the pair's sync never copies them. Check `routing` in dmzd.yml:
the BGP neighbours must accept `<D1>`'s address too (they accepted `<S1>`'s, which it now has).

### C4. The pair's secrets, byte for byte

    dmzctl secret check             # on <D2>: the files of the pair (the ha.* keys: auth_pass_file, sync_key_file)
    scp -p root@<D2>:<each of those paths> <the same path>      # on <D1>, one per file
    dmzctl secret check             # on <D1>: every file present, mode 0600

At least the VRRP password and the sync key. Copy the files, never retype them: a secret with an extra newline is another secret.

### C5. Hold, then take over (the session stays)

From an ssh session on `<S1-LAN-ADDR>`:

    dmzctl ha hold on
    dmzctl host takeover

What happens: the apply deletes the OS's `<TRUNK>.<LAN-VLAN>` and makes dmzd's `lan0` with the same VLAN id and address (the drop says
`with the address of your session`), so the session goes on; `wan0` and `ha0` come up with `<S1>`'s WAN address and the HA address.
No `--rename-links`: the trunk keeps its name. Check from a **second** session (`ssh <S1-LAN-ADDR>`), then:

    dmzctl host confirm
    dmzctl ha status                # hold ON, FAULT
    ip -d -br link                  # wan0@<TRUNK>, lan0@<TRUNK>, ha0@<TRUNK>; no <TRUNK>.<id> left
    ping -c 3 192.168.255.2         # <D2>'s HA address, over the HA VLAN

If you do not confirm, or a check fails, the takeover rolls back by itself: dmzd's VLANs are deleted, the OS's networkd files make
`<TRUNK>.<LAN-VLAN>` again, and the address answers as before (bed V34, with the session on a management VLAN: the same mechanism).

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

- Remove the C1 networkd files (`50-trunk.network`, `50-lan.netdev`, `51-lan.network`): dmzd's win while dmzd runs, but they are what a
  rollback would come back to. With `--mgmt-vlan`, also remove `mgmt0` from node.yml (`links` and `interfaces`) when you no longer need it,
  then `dmzctl apply`, `dmzctl confirm`.
- Keep the exports and the conversions off shared drives.

## Rolling back

| After | Undo with |
|---|---|
| A2 to A4, C2 to C4 | nothing changed on the network; delete the files |
| A5, C5 (not confirmed) | the timer rolls the takeover back by itself; `dmzctl host rollback` does it now |
| A5, C5 (confirmed) | `dmzctl restore --last-good` from the console, or reinstall the box's OS network files |
| B2 | the "Going back" order above |
| C6 | `dmzctl ha pair` again re-pairs; `/var/lib/dmz/ha/pair.log` has every change |
| C7 | `dmzctl ha hold on` on `<D1>`: the addresses go back to `<D2>` |

## Not built yet (Q-HA-60)

- `dmzctl migrate cutover`: part B as one command, refused while held.
- Following the *Sense pair: take the addresses when its CARP adverts stop, give them back when they return (decided, point 2).
- The hold stopping DHCP and BGP announcements by itself (A3 is the manual stand-in).
- `dmzctl ha swap`.
- A management address that stays open for new logins (R-NET-14, endpoints).
- The fast takeover (`dmzctl takeover`) on VLAN devices: it refuses and points here (report-180).
