# Configuration snippets

An index of small, working configuration examples: one shape, one file, each with what it shows. Owner, 2026-12-03 (Q-CFG-11): "a docs/snippets folder which will have a index of configuration exmaples".

## Rules for a snippet

- One file per snippet in this folder, named for the shape (`port-forward-ha-vip.yml`), schema 2 only, with a first comment line saying what it shows.
- Every snippet is validated by a test (`dmzctl validate`'s own function) so it cannot rot; a snippet that fails the validator is not committed.
- A snippet carries no field data: documentation addresses only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 10.x examples).
- Until the snippets exist, an example is a complete one-file document (the legacy `gateway.yml` form, read for one more release) and is named as such: `dmzctl -c FILE validate FILE` works on one file. A configuration is now two files, `node.yml` (hostname, `wan`, `lan`, `ha`) and `dmzd.yml` (everything else); `dmzctl migrate split` splits a one-file document ([TWO-FILES.md](../install/TWO-FILES.md)). A new snippet is a `node.yml` part or a `dmzd.yml` part and says which.
- Every snippet has a row below.

## Snippets

| Snippet | File | What it shows |
|---|---|---|
| [ha-timing.yml](ha-timing.yml) | dmzd.yml part | The pair's HA timing values under `ha_timing:` (takeback delay and period, damping), every value the default (R-CFG-63, Q-CFG-15) |

Next: a port entry bound to an address (Q-FW-17), a per-zone NAT policy (Q-FW-15), an IPsec tunnel (Q-VPN-3).

## Whole-document examples that exist today

These are `reference/examples/` (the owner's golden inputs; not edited here), each a complete one-file document. They are the only complete documents until the snippets exist.

| Example | schema_version |
|---|---|
| [gateway-6in4.yml](../../reference/examples/gateway-6in4.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-bird-ha.yml](../../reference/examples/gateway-bird-ha.yml) | 2 |
| [gateway-bond-bridge.yml](../../reference/examples/gateway-bond-bridge.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-dns-site.yml](../../reference/examples/gateway-dns-site.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-dns.yml](../../reference/examples/gateway-dns.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-ha-6in4.yml](../../reference/examples/gateway-ha-6in4.yml) | 2 |
| [gateway-ha-shared-wan-lab.yml](../../reference/examples/gateway-ha-shared-wan-lab.yml) | 2 |
| [gateway-ha-shared-wan-secondary.yml](../../reference/examples/gateway-ha-shared-wan-secondary.yml) | 2 |
| [gateway-ha-shared-wan.yml](../../reference/examples/gateway-ha-shared-wan.yml) | 2 |
| [gateway-ha-vpn.yml](../../reference/examples/gateway-ha-vpn.yml) | 2 |
| [gateway-ipv6-slaac.yml](../../reference/examples/gateway-ipv6-slaac.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-ipv6.yml](../../reference/examples/gateway-ipv6.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-multi-lan.yml](../../reference/examples/gateway-multi-lan.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-standalone.yml](../../reference/examples/gateway-standalone.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-vlan.yml](../../reference/examples/gateway-vlan.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-vpn-policy.yml](../../reference/examples/gateway-vpn-policy.yml) | 1 (to be rewritten, Q-CFG-11) |
