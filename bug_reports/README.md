# Bug reports

Defects found in dmzd, one file per defect: `report-NN.md`, numbered in the order found (the next free number is the one after the last row below). A defect is a
behaviour that contradicts the spec, a crash, or a security finding; a gap in the spec is a decision record instead (`docs/decision/`).

A defect is fixed in this repository, in the commit that carries its test. The report is written first and says which requirement is broken or new (`R-<AREA>-n`), the
tests that prove the fix, and, where output changes, the golden and the DEVIATIONS row. Reports 01 to 03 were found while the Go rebuild was compared with the formula it
grew from; that formula is deprecated and nothing is fixed there any more, so those three keep their text as history.

Each report has: Status, Found, Issue (the issue on git.ashbyte.com it came from, `dmzd#4` form, or `-`), Area, Requirements, Severity, What happens, Expected, Reproduction, Where in the code, Fix and test, Related decisions.
Status is `open`, `fixed in <version>` (with `rig proof pending` until a rig block has run on the fix) or `fixed`.

| Report | Title | Status |
|---|---|---|
| [report-01](report-01.md) | Numbers and booleans accepted in string fields reach the output with their YAML type | fixed |
| [report-02](report-02.md) | `wan.dns` (and similar iterated keys) given as a number or boolean crashes `validate` | fixed |
| [report-03](report-03.md) | `firewall.wan_to_local: null` and `lan_to_local: null` validate, then `resolve` crashes | fixed |
| [report-04](report-04.md) | The peer's lease env is sourced as root shell on the active node | fixed (rig proof: run 197) |
| [report-05](report-05.md) | The guard sync MAC can be reflected | fixed (rig proof: run 197) |
| [report-06](report-06.md) | The apply is not serialised and its state is not durable | fixed in steps; the socket path waits for Q-APPLY-10 (rig proof: run 194 for the timer; the daemon-path block is still to write) |
| [report-07](report-07.md) | Matched LAN zones 2..n are not in the expected-NIC list, so they are neither renamed nor name-checked | fixed (TestLink_RLINK4_AllMatchedLanZones) |
| [report-08](report-08.md) | `dmzctl confirm` is shadowed by a stub that sends a local user to `--host` | fixed in 1.34.1 (rig proof: run 222) |
| [report-09](report-09.md) | An apply that creates the dnsdist console key fails on `reload dnsdist` when dnsdist is already running | fixed in 1.34.2 (rig proof: run 222) |
| [report-10](report-10.md) | The main ruleset does not accept the API's tcp port on the admin overlay interface | fixed in 1.34.13 (rig proof pending) |
| [report-11](report-11.md) | dmzctl has no `dhcp` command (import dropped by the A-7 move) | fixed in 1.34.14 (rig proof pending) |
| [report-12](report-12.md) | A confirm during the dead-man rollback is accepted and saves a configuration that is no longer live | fixed in 1.36.1 (rig proof pending) |
| [report-13](report-13.md) | The HA overlay endpoint unit has an unescaped `%`, and Kea and conntrackd start before wgha0's inner address exists | fixed in 1.36.2 (rig proof pending) |
| [report-13](report-13.md) | The HA overlay endpoint unit has an unescaped `%`, and Kea and conntrackd start before wgha0's inner address exists | fixed in 1.36.2 (rig proof pending) |
| [report-14](report-14.md) | A leftover Kea overlay drop-in makes Kea's start wait 60 s and fail on a pair that is no longer paired | open again: runs 390 and 396 (1.37.4, 1.37.5), 521 and 522 (1.40.24) failed the same way |
| [report-15](report-15.md) | Kea refuses to load the lease hook from /usr/lib/dmz (run_script only allows /usr/share/kea/scripts) | fixed in 1.37.2 (rig proof pending) |
| [report-16](report-16.md) | Lease names stay in the table minutes after their lease expired (the first ~230 names of a storm) | fixed in 1.37.7 (rig proof: K8 passes, runs 432 and 434) |
| [report-17](report-17.md) | Kea hands one address to two clients in a busy storm (multi-threaded allocation on one node) | open |
| [report-18](report-18.md) | The second apply recreates the HE tunnel on a shared-WAN node that holds the lease | fixed (planDrops); rig proof pending (phase P) |
| [report-19](report-19.md) | The import page shows only a count of static routes, and the interface selection is not applied until "Convert again" | fixed in 1.40.39 (rig proof n/a) |
| [report-20](report-20.md) | The HE tunnel is mapped with placeholders; the tunnel id and login are not read from the export, and the page cannot take the password | partly fixed in 1.40.39 (rig proof n/a); password entry and `routed:` open |
| [report-21](report-21.md) | dmzd-webbs freezes at the takeover plan prompt (the console keeps reading stdin while `sudo dmzctl bootstrap` runs) | fixed in 1.40.40 (field proof pending) |
| [report-22](report-22.md) | A pairing dialog left open on one console blocks the "draft saved" step and the install offer on that node | fixed in 1.40.41 (field proof pending) |
| [report-23](report-23.md) | The RPM and Debian packages install no systemd unit, no dmzd-webbs and fewer docs than the Arch package | fixed in 1.40.43 (build proof pending: packages.yml) |
| [report-24](report-24.md) | The migrate-and-pair flow ends in "bad request": every webbs form is capped at 64 KiB and the editor posts about six times the converted file | fixed in 1.40.45 (field proof pending) |
| [report-25](report-25.md) | The flap-storm test reads the HA damper after a guard restart and fails a working damper | fixed in 1.40.46 (rig proof pending) |
| [report-26](report-26.md) | An apply that removes a virtual link restarts keepalived and conntrackd on the active node and loses held connections | fixed in 1.40.46 (rig proof pending) |
| [report-27](report-27.md) | A standby rebuilds and reloads dnsdist once per count-mismatch reconcile during a lease burst | fixed in 1.40.49 (rig proof pending: K3.reloads) |
| [report-28](report-28.md) | S.rss-fd fails on conntrackd's RSS on the standby (a bounded cache read as a leak) | fixed in 1.40.49 (harness; rig proof pending) |
| [report-29](report-29.md) | S.holders fails after a hard failover that kept the state (silence limit shorter than TCP retransmit backoff) | fixed (harness; rig proof pending) |
| [report-40](report-40.md) | The takeover leaves systemd-resolved running and finds a foreign owner of port 53 only at the apply | fixed in 1.40.70 (rig proof pending) |
| [report-41](report-41.md) | `dmzctl host adopt` writes the machine's hostname verbatim: the draft fails validation on a box with a fully qualified name | fixed in 1.40.75 (rig proof pending) |
| [report-42](report-42.md) | rig-1b-takeover run 744 left hosta-2 without DNS (persistent masks of a confirm not undone; the end check pinned the IP) | superseded by report-44 (the cause: no default gateway after the rollback); nodes recovered by the owner 2026-11-22 |
| [report-43](report-43.md) | Five bring-up defects of the takeover-first flow (boot hang after timesyncd, rollback keeps sysctls, provisioning lost at reboot, console cut, no DNS of its own) | fixed in 1.40.79 (local KVM proof; rig proof pending) |
| [report-44](report-44.md) | A rolled-back takeover leaves a static IPv4 WAN without address and default gateway when the NIC also has a SLAAC address (rig 1b losses) | fixed in 1.40.80 (local KVM proof; rig proof pending) |
| [report-45](report-45.md) | The rollback script can stall in the service restore before it puts the addresses and routes back (rig 1b run 760) | fixed in 1.40.81 (local KVM proof; rig proof pending) |
| [report-46](report-46.md) | The first apply with DNS and lease names fails through the daemon (port 53 freed too late; check mode refuses a unit the apply installs) | fixed in 1.40.81 (local KVM proof; rig proof pending) |
| [report-47](report-47.md) | Connections open before the takeover are dropped for good (no mid-stream pickup on a box that had no firewall; rig 1b runs 760, 763) | fixed in 1.40.82 (local KVM proof; rig proof pending) |
| [report-48](report-48.md) | Every apply through dmzd that changes sysctl fails (`sysctl --system` and the coredump pipe in a private mount namespace) | fixed in 1.40.83 (local KVM proof; rig proof pending) |
| [report-49](report-49.md) | The standalone-to-pair procedure could not be followed (plain apply refused by the NIC renames; secrets made after the apply) | fixed in 1.40.83 (local KVM proof; rig proof pending) |
| [report-50](report-50.md) | A zone added to a running box can never be applied through dmzd (the idle new NIC is not renamed; the rollback removes its .link file) | fixed in 1.40.84 (local KVM proof; rig proof pending) |
| [report-51](report-51.md) | Bootstrap skips the takeover on a fresh systemd-networkd install (no NetworkManager looked like "taken over"), then linkpair blames DAD for a missing ha0 | fixed in 1.40.86 (field proof pending) |
| [report-52](report-52.md) | The installer login is refused at the console: its shell is not in /etc/shells (pam_shells) | fixed in 1.40.87 (field proof pending) |
| [report-53](report-53.md) | The migrator ignores the legacy filter rule list: pfSense rules are neither read nor reported (`lan_to_wan: deny`) | fixed in 1.40.92 |
| [report-54](report-54.md) | A lone replicated lease waits up to 10 s on the standby (spacing meant for bursts) | fixed in 1.40.95 (rig proof pending) |
| [report-55](report-55.md) | N7 on the single rig: a SNAT `to` flow's replies are not translated back (the "N7 snat flake") | closed 2026-12-12: harness, a stale ARP entry at the far end; Q-NET-10 |
| [report-56](report-56.md) | A VIP pair's firewall drops the guard's sync channel from the peer | fixed in 1.40.96 (rig proof pending) |
| [report-57](report-57.md) | A shared-WAN pair waits 120 s for network-online on every boot (no link is required for online) | fixed in 1.40.98 (Q-NET-6, R-SW-45) |
| [report-58](report-58.md) | `dmzctl doctor` reports a 6in4 MTU defect from replies lost on a loaded path | fixed in 1.40.97 (rig proof pending) |
| [report-59](report-59.md) | An apply that turns IPv6 off strips the HA overlay's inner address, and Kea's restart fails | fixed in 1.40.99 (rig proof pending) |
| [report-60](report-60.md) | A migrated BGP node stops announcing the default route the *Sense box announced through kernel redistribution | fixed in 1.40.99 |
| [report-66](report-66.md) | `dmzctl restore --last-good` cannot undo a pair conversion (the NICs are not renamed back) | fixed in 2.1.82 |
| [report-67](report-67.md) | `ddns` refuses wildcard names, and a script stopped halfway cannot be run again | fixed in 2.0.14 |
| [report-68](report-68.md) | `ha plan` / `ha add` / `ha convert` leave `api.listen` on the address that becomes the shared VIP | fixed in 2.0.16 |
| [report-69](report-69.md) | `dmzctl takeover` marks a running takeover failed after one odd `systemctl is-active` answer | fixed in 2.0.17 |
| [report-70](report-70.md) | The lease-names daemon waits on the journal, so a DHCP storm delays the names by the journal's lag | fixed in 2.0.18 |
| [report-71](report-71.md) | bird's start and reload cannot rewrite the BGP role file (read-only /etc in bird.service) | fixed in 2.0.19 |
| [report-72](report-72.md) | After a takeover that rolled back by itself (failed sshd check), the node had no default route | open |
| [report-73](report-73.md) | `ha add` in the field: the pairing failed, and the second box then held the LAN address and the WAN lease beside the standalone first node | fixed in 2.0.29 (rig proof pending) |
| [report-74](report-74.md) | `ha add` refuses a second box that already holds its own planned LAN address | fixed in 2.0.30 (field proof pending) |
| [report-75](report-75.md) | The OPNsense import drops the Route53 zone id of the DynDNS plugin's accounts, so the update needs a permission the key lacks | fixed in 2.0.31 (field: the zone fix works) |
| [report-76](report-76.md) | `ha add` does not handle `routing.bgp`: no reminder for its peers; router id and neighbor source stay on the address that becomes the VIP | fixed in 2.0.33 |
| [report-77](report-77.md) | `ha add` carries only the HA secret, the sync key and the tunnel keys; the second box has no ddns, HE or OSPF secrets | fixed in 2.0.34 (field proof pending) |
| [report-78](report-78.md) | An `admin` block without `enabled: true` validates and is ignored without a word | fixed in 2.0.35 |
| [report-79](report-79.md) | The `ha` path of the admin overlay is given the peer's `lan` public key | fixed on branch (Q-OVL-1: one key per node, `overlay.key`; R-OVL-2, R-CLI-84) |
| [report-80](report-80.md) | A wrong mode on `/etc/dmz/ha` locks networkd out of the HA overlay key; nothing notices until the next boot | fixed on branch (the package's tmpfiles line; R-SEC-41, R-APPLY-61, R-DOC-10) |
| [report-81](report-81.md) | A conntrackd restart on the standby leaves out every idle flow; nothing asks for a resync, and failover still says ready | fixed on branch (the role step after every conntrackd start, `ha resync`, the cache comparison; R-HA-35, R-HA-36) |
| [report-82](report-82.md) | On a shared-WAN standby the doctor probes the internet with a negative packet size and reports "no answer" | fixed on branch (R-DOC-4, R-DOC-2; overlay echo accepted, R-OVL-8) |
| [report-83](report-83.md) | On a shared-WAN standby `dmzctl apply --check` always reports a change the apply never makes | fixed on branch (R-APPLY-62) |
| [report-84](report-84.md) | On a shared-WAN pair a long-lived outbound flow can leave the WAN without NAT, for good | fixed on branch (R-NAT-8 to R-NAT-10, AL-NAT-1; rig proof pending) |
| [report-85](report-85.md) | `dmz_ha_path_damped` is 1 when the path is up, the opposite of its description | fixed on branch (R-HA-25: the metric is `raw && !damped`) |
| [report-86](report-86.md) | A failed takeover's rollback "verifies" a box whose DHCP WAN under networkd is gone | fixed in 2.1.82 |
| [report-87](report-87.md) | A rolled-back first apply leaves the new ruleset (`table inet dmz`) loaded while its files are gone | fixed in 2.0.51 (rig proof pending) |
| [report-88](report-88.md) | `dmzd serve` exits 1 at start when boot recovery cannot reload a handler for a file the rollback already removed | fixed in 2.0.52, 2.0.55 (rig proof pending) |
| [report-89](report-89.md) | A feature whose packages are not installed cannot be applied through the daemon (the plan, a check run, fails on the absent unit) | fixed in 2.0.53 (rig proof pending) |
| [report-90](report-90.md) | A rolled-back first apply leaves `05-dmz-unused-<nic>.network` and the LAN address behind | fixed in 2.0.54 (rig proof pending) |
| [report-91](report-91.md) | Dropping `routing:` leaves bird.service enabled and failing at the next boot | closed (2.0.58; rig proof pending) |
| [report-92](report-92.md) | AL-WAN-1 fires all day on the standby of a shared-WAN pair | fixed in 2.0.60 (rig proof pending) |
| [report-93](report-93.md) | A WAN outage of 5 minutes on an HA node raises no alert and leaves no metric | fixed in 2.0.60 (rig proof pending) |
| [report-94](report-94.md) | An apply on a node whose `inet dmz` table is gone loads the hold ruleset and never the main one | fixed in 2.0.65 (rig proof: run 1200) |
| [report-95](report-95.md) | On Fedora the rollback of a first apply keeps `table inet dmz` loaded; a failed bird.service stays failed after `routing:` is dropped | fixed in 2.0.66 (rig proof: run 1199, 1200) |
| [report-96](report-96.md) | A shared-WAN failover takes 1.3 to 2.5 s of which more than half is dhcpcd's start-up, and the new active node drops replies of flows it just committed | open |
| [report-97](report-97.md) | A data race between the guard's reload (SIGHUP) and its tick on the WAN device name | fixed in 2.1.2 |
| [report-98](report-98.md) | Egress pinned to the VIP: during a hard failover the peer sees the node's own address as the source | open |
| [report-111](report-111.md) | The standby of a shared-WAN pair cannot reach the internet: the sync puts the active node's NAT entry of the standby's own traffic into the standby's kernel table | fixed in 2.1.55 (rig proof pending: N10.standby-internet) |
| [report-112](report-112.md) | The replies to a shared-WAN standby's own traffic are dropped on the standby (antispoof, and the reverse-path check where no routing daemon runs) | fixed in 2.1.56 (rig proof pending: N10.standby-internet) |
| [report-113](report-113.md) | A static route to 10.0.0.0/8 is refused when the LAN is inside it | fixed in 2.1.57 (Q-RT-2; field proof: confirmed by the owner 2026-12-07) |
| [report-114](report-114.md) | `dmzctl bootstrap` on the primary issues a pairing token but does not print it when a later step refuses (it is only in `pairing.json`) | fixed in 2.1.59 |
| [report-115](report-115.md) | A second node cannot be brought up from a half-configured state: missing HA secrets, the unrenamed HA NIC and the pairing token form a circle (case study) | open; messages and token fixed in 2.1.62, the secrets circle in 2.1.64 (HA held); pair finished in the field 2026-12-09 |
| [report-116](report-116.md) | `bootstrap --join` logs in to the primary as root with a key only; field units allow neither | fixed in 2.1.65, field-proved 2026-12-09 (key login and sudo password) |
| [report-117](report-117.md) | The daemon keeps reading gateway.yml after the first apply splits it into node.yml and dmzd.yml | fixed in 2.1.68 (rig run 1513) |
| [report-118](report-118.md) | An apply that adds a VLAN with DHCP fails Kea's check before networkd has made the VLAN | fixed in 2.1.68 (rig run 1513) |
| [report-119](report-119.md) | The 6in4 broker update job fails at every boot while its password is left for later (critical AL-BOOT-4) | fixed in 2.1.68 (rig run 1513) |
| [report-120](report-120.md) | dmzctl vpn status and the IPsec metrics never read charon: vici packet types off by one | fixed in 2.1.68 (rig run 1513) |
| [report-121](report-121.md) | An IPsec site-to-site tunnel with both SAs up carries no traffic between the LANs (the R-NAT-8 guard dropped the plaintext) | fixed in 2.1.68 (rig run 1513) |
| [report-122](report-122.md) | rig-sa irtt probes to the fake ISP get no handshake reply (harness) | open, fix made 2026-12-12 (irtt --set-src-ip), awaiting a rig-sa run |
| [report-123](report-123.md) | a rollback restarts a service that was stopped before the apply | fixed |
| [report-124](report-124.md) | An IPsec tunnel whose peer is away for more than about three minutes stays down (strongSwan gives up after one retransmission sequence) | fixed in 2.1.69 (local bed, rig run 1558) |
| [report-125](report-125.md) | The first apply with a VPN namespace through the daemon is refused: "Could not find the requested service dmz-vpn@<ns>.service" | fixed in 2.1.70 (run 1564) |
| [report-126](report-126.md) | On Fedora `dmzctl vpn status` and the IPsec metrics find no charon: its socket is /run/strongswan/charon.vici | fixed in 2.1.71 (run 1579) |
| [report-127](report-127.md) | After a takeback the IPsec tunnel seemed to stop answering (a harness artefact) | closed: the harness's finish jobs started before the site's probe ended (run 1591) |
| [report-128](report-128.md) | dmzd-webbs answers a pairing search on an interface it was not started on, naming another link's address | fixed in 2.1.72 |
| [report-129](report-129.md) | The takeover's NAT heal, WAN shaping's role step and the shared WAN's dhcpcd hook log through logger, which blocks on a stuck journal | fixed in 2.1.76 |
| [report-130](report-130.md) | time.tz accepts an unknown zone name or a broken POSIX rule | fixed in 2.1.80 |
| [report-131](report-131.md) | dmzctl ha sync push does not carry the time section | fixed in 2.1.80 |
| [report-132](report-132.md) | On Fedora (SELinux enforcing) every apply fails at /etc/profile.d/10-tz.sh | fixed in 2.1.84 (rig-fed run 1632) |
| [report-133](report-133.md) | With logging.ship.loki.buffer_mb 256 Vector refuses to start and every apply fails | fixed in 2.1.85 |
| [report-134](report-134.md) | A VLAN on a NIC named by MAC is not configured in time: udev tries to rename it to the NIC's name | fixed in 2.1.87 (the rename is gone in run 1663); report-135 was behind it |
| [report-135](report-135.md) | An apply that starts to use a spare NIC keeps it unmanaged through the reload; a VLAN put on it never comes up | fixed in 2.1.88 (rig-1 run 1666) |
| [report-136](report-136.md) | Without conntrackd's external cache the standby echoes the active node's flows back; about 0.7 % of new connections lose their NAT entry | fixed in 2.1.91 (rig-1 run 1696: 0 of 240008 failed; failover suite run 1697) |
| [report-137](report-137.md) | `match: {name}` renders `OriginalName=`, which never matches a predictable NIC name (`ens18`, `enp1s0`) | partly fixed in 2.1.93 (import and takeover bind names to MACs); a hand-written name applied directly is open |
| [report-138](report-138.md) | A declared ethernet link's `mtu` takes effect only at the next udev pass; doctor's AL-NET-1 then asks to declare what is declared | fixed in 2.1.98 (Q-LINK-4 C) |
| [report-139](report-139.md) | The rollback restarts networking.service after ifup@IF, which leaves an allow-hotplug interface down: the node is unreachable | fixed in 2.1.97 (rig-deb-a run 1758) |
| [report-140](report-140.md) | A restore point in a folder the user cannot read loops forever, so a non-root in-process apply hangs | fixed in 2.1.94 |
| [report-141](report-141.md) | The keepalived starvation test's case B fails intermittently in a full `make check` | open |
| [report-142](report-142.md) | A save through the API or dmzctl drops the comment heading node.yml and dmzd.yml | open |
| [report-143](report-143.md) | The apply replaces `/etc/hosts` and loses the entries an admin wrote | fixed in 2.5.1 (rig proof: run 1783) |
| [report-144](report-144.md) | The new hostname is set before the firewall is loaded, and multicast leaves on the shared WAN | fixed in 2.5.1 (rig proof: run 1783) |
| [report-145](report-145.md) | The witness syncs the disk before it answers a node's first request | fixed in 2.5.2 (rig proof: run 1794) |
| [report-146](report-146.md) | conntrackd fails at boot on an HA node that is not paired | open |
| [report-147](report-147.md) | Both split-ha nodes carry every slice when a NIC kept a generated link-local address | fixed in 2.5.4, proven on rig-1 |
| [report-148](report-148.md) | In split-ha the second slice's DHCP clients get an offer and never a lease | fixed in 2.5.5, proven on rig-1 |
| [report-149](report-149.md) | Free text of the configuration reaches other programs' files without a character class | fixed in 2.5.7 |
| [report-150](report-150.md) | Secret placeholders are filled in in every rendered file | fixed in 2.5.7 |
| [report-151](report-151.md) | The apply role can change where a stored credential is sent | fixed in 2.5.7 |
| [report-152](report-152.md) | `firewall.publish` accepts an address of the firewall itself | fixed in 2.5.7 |
| [report-153](report-153.md) | Secret file contents reach the IPsec configuration as syntax | fixed in 2.5.8 |
| [report-154](report-154.md) | `firewall.publish` accepts the HA peer's own LAN address on a VIP pair | fixed in 2.5.8 |
| [report-155](report-155.md) | Smaller items of the review of 2.5.7 | fixed in 2.5.8 |
| [report-156](report-156.md) | `sysctl.dangerous` accepts kernel settings that run programs | fixed in 2.5.8 |
| [report-157](report-157.md) | `ci_run.py wait` finishes a run early when other runs overlap it | open |
| [report-158](report-158.md) | A release holds one set of `.deb` files, from Debian or from Ubuntu, without saying which | open |
| [report-159](report-159.md) | `publish` did not start when v2.5.9 was published, and its Run workflow form had no field for the tag | form fixed; dispatch by hand |
| [report-160](report-160.md) | `dmzctl validate --peer` reads the peer's dmzd.yml without its node.yml | fixed |
| [report-161](report-161.md) | The Overview shows no network on a box whose `lan` is one mapping ("Networks on 00", "Fixed addresses 0") | fixed |
| [report-162](report-162.md) | A Debian upgrade leaves the old dmzd running beside the new dmzctl | fixed (rig proof pending) |
| [report-163](report-163.md) | The Overview samples only the WAN: an uplink's traffic is missing | fixed in 2.5.13 (rig proof pending) |
| [report-164](report-164.md) | GET /v1/interfaces gives an uplink no role | fixed in 2.5.13 |
| [report-165](report-165.md) | A multi-WAN member whose link went down and up stays down: its routes are not put back | fixed in 2.5.14 (rig proof: run 1908) |
| [report-166](report-166.md) | The OPNsense migrator drops a routable loopback without a word and loses outbound NAT rows dmzd could carry | fixed in 2.5.16 |
| [report-167](report-167.md) | An IPv6 address on a plain interface is disabled by sysctl and has no neighbour discovery | fixed in 2.5.17 |
| [report-168](report-168.md) | The migrator writes an interface group's rules in export order, after the member interfaces' own rules | fixed in 2.5.17 |
| [report-169](report-169.md) | The migrator and migrate check read OPNsense's MVC filter rules in XML order, not by their sequence | fixed in 2.5.17 |
| [report-170](report-170.md) | A zone's "pass any to any" becomes lan_to_wan: allow, which loses its way to the other zones | fixed in 2.5.17 |
| [report-171](report-171.md) | Routes a BGP neighbour sends outside its zone's allow set are refused silently | open |
| [report-172](report-172.md) | OPNsense Source NAT rules (Firewall > NAT > Source NAT) are dropped silently | fixed in 2.5.21 |
| [report-173](report-173.md) | Two outbound NAT rules with the same source and the same address give a file that does not validate | fixed in 2.5.21 |
| [report-174](report-174.md) | migrate scrub left the owner's domain in place when it stood whole in a field the scrub does not know | fixed in 2.5.22 |
| [report-175](report-175.md) | "LAN to any" followed by other pass rules gave lan_to_wan: deny, so the LAN had no way to the internet | fixed in 2.5.24 |
| [report-176](report-176.md) | secret generate made a 64-character VRRP password, and the takeover failed on it | fixed in 2.5.25 |
| [report-177](report-177.md) | a BGP neighbour reached directly was given a loopback source, and the sessions stayed in Connect | fixed in 2.5.26 |
| [report-178](report-178.md) | conntrackd failed at boot before the HA link had its address, and was never restarted | fixed in 2.5.27 |
| [report-179](report-179.md) | the migrated BGP neighbours were believed for nothing the cores announced, without a word in the report | fixed in 2.5.28 |
| [report-180](report-180.md) | `dmzctl takeover` on VLANs of one trunk writes a configuration that does not validate | fixed in 2.5.34 |
| [report-181](report-181.md) | a declared ethernet link's `match.name` took any text | fixed in 2.5.31 |
| [report-182](report-182.md) | After a restart with another key, the split elector's slices come out differently from run to run (TestHost_RELECT21 fails in CI) | open |
| [report-183](report-183.md) | keepalived hangs or crashes when the directory of the persistent-hold track file is missing, and the HA apply fails | fixed in 2.5.37 (schema-3) |
| [report-184](report-184.md) | `dmzctl links legacy --move` refuses with "links in both" on a node that has its roles | fixed in 2.5.39 |
