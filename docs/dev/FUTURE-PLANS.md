# Future plans

Ideas logged for work after the current releases. None of this is a requirement or is built. The bring-up freeze applies (until M3 of [AUDIT-2026-11-21.md](AUDIT-2026-11-21.md)), and each item has a row in the frozen requests of [NEXT-RELEASE.md](NEXT-RELEASE.md). When an item starts, it becomes spec requirements and decision records. Related plans: [IMAGE-BUILD-PLAN.md](IMAGE-BUILD-PLAN.md) (install images), [SECURITY-PLANS.md](SECURITY-PLANS.md) (IDS/IPS and hardening).

## 1. Wireless on dmzd devices (owner, 2026-11-23: "that will wait")

### 1.1 What it could cover

| Use | Mechanism | Priority guess |
|---|---|---|
| **A wireless LAN zone**: the box is the access point for a zone (staff, guest, IoT) | `hostapd` on an AP-capable radio | first |
| **Several SSIDs, one zone each** (guest isolated from staff) | multiple BSS on one radio, each its own interface and zone | with the first |
| **A wireless WAN or backup uplink** (the box joins someone else's Wi-Fi) | `wpa_supplicant` or `iwd` in client mode | later |
| **Cellular WAN failover** (LTE/5G modem): not Wi-Fi, but the same "non-Ethernet uplink" questions | ModemManager, a WAN with a lower priority | later, its own plan |
| WPA-Enterprise (802.1X, per-user keys) | `hostapd` with a RADIUS server | later |

Not planned: mesh, wireless HA links, wireless management networks.

### 1.2 Design sketch

- **Config:** a zone (or a zone's interface) gains a wireless block in the typed model: `ssid`, `security` (WPA3-SAE, the WPA2/WPA3 transition mode for old clients, never open or WEP), a `passphrase_file`, `country` (required: no default regulatory domain), `band` and `channel` (or `auto`), and `client_isolation` (default on for guest-like zones). The passphrase file follows the same secret rules as the HA and sync keys: 0600, not a symlink, checked by `host check` (the R-CLI-52 secret rows).
- **Rendering:** `hostapd.conf` per radio from the typed model, never by patching text. One systemd unit per radio. The wireless interface (or a bridge for it) is the zone's interface for networkd, the firewall, Kea and the resolver. Nothing downstream of the zone needs to know it is wireless.
- **Validation:** the radio must support AP mode and the number of BSS asked for (`iw list`: supported interface modes, valid interface combinations). The country code must be set. `wireless-regdb` and the right `linux-firmware` split package must be present. A missing capability is a validate or `host check` error, not a runtime surprise.
- **Takeover:** `host check` has to see a `wlan*` interface owned by NetworkManager, `iwd` or `wpa_supplicant` and say so. The fast takeover (R-CLI-70) must never choose a wireless interface as the WAN or management interface by accident.
- **HA:** radios belong to one box, so a wireless zone does not fail over like a VIP zone. Options for later: wireless only on standalone boxes, or both nodes run an AP with the same SSID and the zone's gateway address moves as a VIP. The second needs a decision and a test bed.
- **Observability:** metrics per radio and SSID (associated stations, channel, retries, noise), alert ids in [../admin/ALERT-CATALOGUE.md](../admin/ALERT-CATALOGUE.md) (radio down, regulatory or DFS channel change, hostapd restart loop).
- **webbs and the installer:** offer the wireless zone only after the wired path is solid, and only when an AP-capable radio is found.

### 1.3 Testing

- **No hardware needed for most of it:** the kernel module `mac80211_hwsim` creates simulated radios. A local KVM scenario in `tests/vm/` and a CI job can run `hostapd` on one simulated radio and a `wpa_supplicant` client on another, then check association, DHCP from Kea, the firewall's zone rules and client isolation.
- **Hardware proof:** one supported card on a rig node (chipsets with good AP mode on Linux: ath10k, ath11k, mt7915, mt7921/mt7922 for client mode) for the radio, DFS and firmware realities hwsim cannot show.

### 1.4 Open questions (for when it starts)

1. Which zones may be wireless: any LAN zone, or only a new zone kind?
2. Do the image builds ([IMAGE-BUILD-PLAN.md](IMAGE-BUILD-PLAN.md)) include the wireless firmware by default (bigger image) or as an option?
3. Do we support wireless WAN at all, or only cellular for a backup uplink?
4. Which hardware does the owner want to target first?

## 2. split-ha: two dedicated nodes, each owning a slice of VIPs (owner, 2026-12-03)

Owner: "We don't want to implement this today, but I will eventually want to implement it", and "I can get you the configuration directories for the current manual implementation and you can consider it. Just file that under future work and I will eventually bring the evidence in a meaningful way."

- The architecture is written up in [SPLIT-HA.md](SPLIT-HA.md) (the initial LAN-side mode is built, [spec/split-ha.md](../spec/split-ha.md); the rest is design).
- **Evidence to come from the owner:** the configuration directories of the manual implementation the owner runs today. Nothing is waiting on it; when it arrives, compare it with section 4 and section 5 of SPLIT-HA.md (what the guard, conntrackd and the NAT do there that dmzd would have to do) and record the differences in that file.
- **Where it goes:** the repository is public and the directories are field configuration, so they go in `samples/` (git-ignored), never in a committed file; SPLIT-HA.md carries only what was learned, with no addresses, names or secrets.
- Related decisions that keep the door open: Q-HA-39, Q-FW-17, Q-FW-18, Q-CFG-11, Q-FW-15.
