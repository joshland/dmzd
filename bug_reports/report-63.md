# report-63: a WAN without icmp in wan_to_local dropped tunnelbroker.net's endpoint check, so every update was refused

- **Status:** fixed in 1.40.101
- **Found:** 2026-11-25, owner, on the first field unit (1.40.100): with the right tunnel id, login and update key, `dmzctl ipv6 tunnel update`
  still got `good 127.0.0.1` (report-61 now reports it as a failure). The unit's WAN does not answer pings (`wan_to_local` without `icmp`).
- **Area:** firewall rules of the 6in4 tunnel
- **Requirements:** R-HE-4, R-HE-6, R-FW-20
- **Severity:** high for a DHCP WAN with a tunnel and WAN ping off: IPv6 can never come up

## What happens

Before it moves a tunnel to a new IPv4 endpoint, tunnelbroker.net pings that address from its checker, 66.220.2.74; with no reply it answers
`good 127.0.0.1` and keeps the old endpoint (wrong credentials are `badauth`, a wrong tunnel id `nohost`). R-HE-4 accepted echo-request only
from `server_ipv4`, the tunnel server, on the assumption that the broker's check came from there. With `icmp` in `wan_to_local` (the default)
the WAN answers everyone and the gap never showed; the field unit leaves it out.

## Fix

`internal/render/firewall.go`: with `tunnel.update`, accept echo-request from 66.220.2.74 on the WAN at 5/second, after the tunnel server's
rule. Goldens: `nftables.nft` of gateway-6in4 and gateway-ha-6in4. Test: TestHE_RHE4_Report63_BrokerEndpointCheckReachesTheWAN.

The checker's address is HE's and not published as a contract (forum reports name it); it is a constant, not a setting (the schema is the
owner's). If HE moves it, the update fails the same way and this constant changes.

## Related decisions

Q-V6-2. report-61, report-62.
