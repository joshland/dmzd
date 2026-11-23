# The webbs form: the network plan and the pair mode (Q-WEB-1, R-WEB-17)

The requirements are in [../spec/webbs.md](../../spec/webbs.md) (R-WEB-17 built; the pair mode, R-WEB-18 onwards, is decided but not written). The reference page is [../mockups/webbs.html](../mockups/webbs.html): a static page, not served, that the real page was built from. Open it in a browser to see both nodes side by side.

## What the form does now (R-WEB-17)

- **One plan, then the node.** An expandable *network plan* lists each network once: interface name, IPv4 base with CIDR, the WAN's static or dhcp choice, and the services (DHCP with its range, DNS, a zone's internet access). The node cards below ask only for the variable octets of this node's addresses, with the network's fixed octets shown in front (`10.10.0.` `[1]` `/24`).
- **Fixed octets follow the CIDR:** a /24 or /29 fixes three, a /16 two (the host is typed `0.1`), a /8 one. At least one octet is fixed.
- **The server joins, the script only helps.** `internal/webbs/plan.go` joins base and host part into the same posted fields as before (`lan_address`, `dhcp_from`, ...), so `Form`, the checks, `YAML()` and the save step did not change. A post with the full field and no `_host` part still works. `assets/form.js` keeps the fixed text in step, adds and removes zones and keeps the draft beside the form current by posting the form to `/draft`.
- **No inline script or style** (CSP `style-src 'self'`, `script-src 'self'`). The shape (standalone, static VIP, shared WAN) shows its sections with `:has()` in the style sheet.
- **A shared-WAN pair** always drafts a DHCP WAN (R-WEB-6) and takes the shared LAN gateway (`ha.vip.lan`) like a VIP pair.
- **DHCP ranges** are checked by the form (inside the network, in order) and by the core validator (R-VAL-205 to 207: not the network or broadcast address, not over a node or VIP address). The mockup runs the second set in the browser; the real page shows them from the validator after a check.

## Pair mode (Q-WEB-1, R-WEB-19 to R-WEB-24)

The contract is [../contracts/webbs-pairing.md](../../contracts/webbs-pairing.md). In short: started on a network interface, `dmzd-webbs` answers a search on IPv6 link-local and opens a second listener (TLS, port 8445). The admin of the first node searches (console `pair`, or **Find peer** in the page), picks the peer and types the peer's pairing code. The code is never sent: a keyed hash of it, bound to the certificate of the connection and both nonces, is, so a relay in the middle fails even with the right code. Three wrong codes lock that address for five minutes; none of it can stop the program.

Paired, the form shows both nodes (this node blue, the peer amber, shared values purple), every interface of both editable, the roles opposite, and each node's peer addresses derived. One save sends the peer its own `gateway.yml` (validated again there) and then writes this node's. The peer's console reports it and offers its own install.

Files: `internal/webbs/pair.go` (channel, search, link), `pairpage.go` (the pair view, cross-checks, the `/pair` pages), `pairconsole.go` (the console dialog), `cmd/dmzd-webbs/main.go` (the console reader and the `pair` command).

Not done: the secrets (VRRP password, sync key) over the channel (decided later, Q-WEB-1 item 7); a run between two machines on a rig.

## IPv6 (R-WEB-18)

One choice in the plan: off, on all interfaces, or choose per interface. Each LAN and zone has its `/64` once; a node types the host part (the low 64 bits). A pair also types the shared gateway (`ha.vip.lan6`). The WAN has slaac or static on a standalone box only: with `ha` the schema takes just a 6in4 tunnel, so a pair's WAN never has IPv6 and "all interfaces" skips it.

## Not in the form yet

- The 6in4 tunnel on the WAN (a pair that wants WAN IPv6 needs it).
- `lan.ipv6.ra` and `lan.ipv6.dns` (schema defaults are used).

## Tests still to run or write

Listed in [NEXT-RELEASE.md](../NEXT-RELEASE.md) section 6, item 6: two machines over link-local, wrong codes on a real link, the console glue, a browser test of `form.js` and the paired view, an IPv6 pair against a rig, static WAN IPv6, and the install on the second node.
