# Replacing an OPNsense or pfSense HA pair, secondary first

One box at a time, with as much time between the steps as you need: the *Sense secondary's hardware becomes a dmzd node that is
**held** (its shared addresses offline) beside the *Sense primary, which stays in service. In a test window the *Sense primary lets
go and the dmzd node carries the traffic; then you go back, or keep it and replace the primary's hardware too. Decision:
[Q-HA-60](../decision/Q-HA-60.md); the hold: R-HA-59 ([ha](../spec/ha.md)).

**Status (2026-12-20, 2.5.15).** Steps 1 to 4 use built and tested commands (`ha hold` was proved on the local bed, V33, not yet on a rig
or in the field). The test window (step 5) is done **by hand** today: `dmzctl migrate cutover` (R-MIG-18) and the watcher that follows the
*Sense pair's CARP adverts (Q-HA-60 point 2) are not built. Step 6, pairing the second box from its own export, has not been run end to end:
do it first on a spare pair or the local bed.

## Why the dmzd node cannot simply join the *Sense pair

*Sense shares addresses with CARP, dmzd with VRRP (keepalived). They use the same IP protocol, multicast address and virtual-MAC range, but
neither can read the other's adverts, and state sync is pfsync on one side, conntrackd on the other. A dmzd node with the shared addresses
configured and **not held** would hear no master it understands, make itself master and answer for the same addresses as the *Sense primary.
The migrator copies the CARP VHID into `ha.vrid`, so it would also collide on the same id. Hence the hold, from before the takeover.

## What you need

- The **secondary's** export (System > Configuration > Backups on the *Sense secondary) and the **primary's** export (for step 6).
- The secondary's hardware freed for dmzd: Arch Linux with the dmzd package, 2.5.15 or later (`pacman -Q dmzd`), see [INSTALL.md](INSTALL.md).
- Its NICs on the same segments as before. The node must see every segment that carries a CARP address.
- The console (the takeover renames and moves links).

## 1. Convert the secondary's export

    dmzctl migrate opnsense --in secondary-config.xml --out /root/mig --node b \
        --nic ens18=wan --nic ens19=lan --nic ens20=ha

`--nic` says which of this box's NICs (`ip -br link` lists them) takes which role: `wan`, `lan` (the first zone), `ha` (the new HA link)
or a zone's name. The file finds each NIC by its name and the takeover binds it, so **no MAC is ever typed** (R-MIG-26). When the *Sense
box carried the WAN and the LAN as VLANs on one port (`ix0_vlan421`, `ix0_vlan427`), give that port one NIC for both roles:
`--nic eno1=wan --nic eno1=lan --nic eno2=ha`. A NIC that is not on this box is noted, not refused: you can convert on a workstation
for the box it is meant for. Without `--nic` the file has `FILL-IN-MAC-OF-...` placeholders and the report says which `--nic` to add.

The command prints an address table with two files. For a takeover use **`gateway.yml`**: it carries the secondary's own addresses (the
column marked *duplicate of the *Sense box*), which are free once the secondary is off. `gateway-parallel.yml` (the next free addresses)
is for running a node beside a box that stays up, not for this guide.

`--node b` makes this file the pair's secondary, with the *Sense primary as its peer. The CARP addresses on the WAN and the first LAN become
`ha.vip` with the VHID as `ha.vrid` (R-MIG-8); the addresses of the zones are the secondary's own, which are free now that its hardware is
yours. Read `/root/mig/migration-report.md`: BY HAND rows are not carried over (see [MIGRATE-CHECK.md](../admin/MIGRATE-CHECK.md)).
Check that `gateway.yml` validates (`dmzctl validate /root/mig/gateway.yml`) and copy it to `/etc/dmz/gateway.yml`.

## 2. Turn DHCP off in the file (until the test window)

The hold keeps the addresses offline; **it does not stop DHCP yet.** Kea runs as the hot-standby partner of a peer that is not there,
and a standby that counts unanswered clients starts serving. While the *Sense primary serves DHCP, set in every zone:

    dhcp:
      enabled: false    # the range and reservations stay in the file for the test window

Look at BGP too: if the *Sense secondary had its own BGP session, the neighbour still expects it; if not, leave `routing.bgp` out until
step 6 (two routers announcing the same prefixes is a decision for the network, not the node).

## 3. Hold, then take over

    dmzctl secret check                 # make the files it lists: dmzctl secret generate PATH (vrrp.secret, sync.key, ...)
    dmzctl validate
    dmzctl ha hold on                   # before anything starts: keepalived starts in FAULT, no shared address
    dmzctl host takeover --rename-links

`ha hold on` works before the takeover and survives reboots. Check from a second ssh session that the box is still reachable, then confirm
the takeover with **`dmzctl host confirm`** (not `dmzctl confirm`, which confirms an apply; without it the box returns to its previous network
management when the window ends). Then check:

    dmzctl ha status                    # "hold ON"; VRRP FAULT
    ip -br addr                         # the secondary's own addresses, no CARP address
    dmzctl doctor                       # ha.vrrp: "VRRP FAULT on purpose: held"
    dmzctl migrate check --sense secondary-config.xml

The node now routes nothing for the clients (they use the *Sense primary's shared addresses) but is up on its own addresses: reach it,
look at its rules, its routes, its BGP session if it has one. It can stay like this for days.

## 4. Before the window: the way back

Write down how you will go back, and check it works: on *Sense, Interfaces > Virtual IPs > Status, **Temporarily Disable CARP** (or pause
the pfSense box) releases the shared addresses; enabling CARP again (or resuming) takes them back. A *Sense node in **persistent CARP
maintenance** still advertises and still holds the addresses when it is alone: that is not letting go.

## 5. The test window (by hand today)

In this order:

1. *Sense primary: **Temporarily Disable CARP** (or pause the box). Check from another host that nothing answers for the shared
   addresses (`arping -c 3 <VIP>`).
2. dmzd node: DHCP on, under the confirm window: set `dhcp.enabled: true` in each zone, `dmzctl apply`, `dmzctl confirm` (if you do not
   confirm, it rolls back).
3. dmzd node: `dmzctl ha hold off` (type the host name). keepalived hears no VRRP peer and takes the shared addresses within seconds:
   `dmzctl ha status` says MASTER, `ip -br addr` shows the VIPs.
4. Test what you came to test: clients, routing, port forwards, VPNs, BGP.

**Going back**, again in order: `dmzctl ha hold on` on the dmzd node first (the addresses leave at once), then DHCP off (`dhcp.enabled:
false`, apply, confirm), then enable CARP on the *Sense primary (or resume it). Enabling CARP while the dmzd node still holds the addresses
puts two masters on the segment.

## 6. Keep it: replace the primary's hardware

Once you trust the dmzd node, the *Sense primary's hardware becomes the second dmzd node. Convert the **primary's** export the same way
(`--node a`): its file holds the primary's own addresses, the same `ha.vip` and the dmzd node as its peer, so the roles stay as the
hardware had them (no swap needed). Hold the new node too (`dmzctl ha hold on` before its takeover), give it the pair's secrets, pair the
two (`dmzctl ha pair` on both, [HA-CONVERT.md](HA-CONVERT.md) steps 9 to 11 and [BOOTSTRAP.md](BOOTSTRAP.md)), check `dmzctl ha status`
on both ("failover ready"), then `dmzctl ha hold off` on it. With preempt the primary takes the shared addresses back; without, they stay.

`dmzctl ha add` is the other way: it makes a **shared-WAN** pair from the dmzd node (which becomes the primary) and a fresh box
([HA-ADD.md](HA-ADD.md)); `dmzctl ha swap`, to give the roles back to the original hardware afterwards, is decided (Q-HA-60) and not built.

## Not built yet (Q-HA-60)

- `dmzctl migrate cutover`: step 5 as one command, refused while held.
- Following the *Sense pair: take the addresses when its CARP adverts stop, give them back when they return (point 2, to confirm).
- The hold stopping DHCP and BGP announcements by itself (step 2 is the manual stand-in).
- `dmzctl ha swap`.
