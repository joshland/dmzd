# The webbs form: the network plan and the pair mode (Q-WEB-1, R-WEB-17)

The requirements are in [../spec/webbs.md](../spec/webbs.md) (R-WEB-17 built; the pair mode, R-WEB-18 onwards, is decided but not written). The reference page is [../mockups/webbs.html](../mockups/webbs.html): a static page, not served, that the real page was built from. Open it in a browser to see both nodes side by side.

## What the form does now (R-WEB-17)

- **One plan, then the node.** An expandable *network plan* lists each network once: interface name, IPv4 base with CIDR, the WAN's static or dhcp choice, and the services (DHCP with its range, DNS, a zone's internet access). The node cards below ask only for the variable octets of this node's addresses, with the network's fixed octets shown in front (`10.10.0.` `[1]` `/24`).
- **Fixed octets follow the CIDR:** a /24 or /29 fixes three, a /16 two (the host is typed `0.1`), a /8 one. At least one octet is fixed.
- **The server joins, the script only helps.** `internal/webbs/plan.go` joins base and host part into the same posted fields as before (`lan_address`, `dhcp_from`, ...), so `Form`, the checks, `YAML()` and the save step did not change. A post with the full field and no `_host` part still works. `assets/form.js` keeps the fixed text in step, adds and removes zones and keeps the draft beside the form current by posting the form to `/draft`.
- **No inline script or style** (CSP `style-src 'self'`, `script-src 'self'`). The shape (standalone, static VIP, shared WAN) shows its sections with `:has()` in the style sheet.
- **A shared-WAN pair** always drafts a DHCP WAN (R-WEB-6) and takes the shared LAN gateway (`ha.vip.lan`) like a VIP pair.
- **DHCP ranges** are checked by the form (inside the network, in order) and by the core validator (R-VAL-205 to 207: not the network or broadcast address, not over a node or VIP address). The mockup runs the second set in the browser; the real page shows them from the validator after a check.

## What is decided and not built (Q-WEB-1)

Pair mode: the page finds the other node's `webbs` over IPv6 link-local on the interface chosen at startup, pairs with a separate one-time pairing code (typed in the page or on the console; three tries, never a crash), and then shows both nodes at once, colour-coded (fw1 blue, fw2 amber, shared values purple), with the peer's addresses derived and cross-checks (distinct hostnames and addresses, opposite roles, equal shared values). The pairing proof is a keyed hash of the code and the peer's certificate fingerprint, so a machine on the link cannot answer for the peer. Holding both codes is the consent: no confirmation on the peer's console. The secrets (VRRP password, sync key) stay with `dmzctl bootstrap` for now.

To write before it is built: the requirements R-WEB-18.., a contract `docs/contracts/webbs-pairing.md`, and the console text after a pair save (where each node's file is, what to run on each box).

## IPv6 (R-WEB-18)

One choice in the plan: off, on all interfaces, or choose per interface. Each LAN and zone has its `/64` once; a node types the host part (the low 64 bits). A pair also types the shared gateway (`ha.vip.lan6`). The WAN has slaac or static on a standalone box only: with `ha` the schema takes just a 6in4 tunnel, so a pair's WAN never has IPv6 and "all interfaces" skips it.

## Not in the form yet

- The 6in4 tunnel on the WAN (a pair that wants WAN IPv6 needs it).
- `lan.ipv6.ra` and `lan.ipv6.dns` (schema defaults are used).
