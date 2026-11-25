# report-65: dnsdist dropped DNS from an IPv6 network routed behind a LAN

- **Status:** fixed in 1.40.103
- **Found:** 2026-11-25, owner, on the first field unit (1.40.102): clients on an IPv6 /64 behind the LAN's core router (declared in `routes:`
  via the router's LAN address) sent queries to the box's LAN IPv6 address on port 53; `tcpdump` showed the queries arriving on the LAN and no
  answer, and dnsdist listened on `[::]:53`.
- **Area:** dnsdist's client ACL
- **Requirements:** R-DNS-7, R-RT-7
- **Severity:** high for a LAN with IPv6 networks behind a router: those clients get no DNS over IPv6 (they fall back to IPv4 when they have it)

## What happens

The firewall accepts an IPv6 network routed behind a LAN as a legal source on that LAN (R-RT-7), so the queries reach dnsdist. dnsdist's
ACL is the zones' `nets`, and those held the zone's IPv4 client networks (its own, its IPv4 routes, relay subnets, remote networks) and the
zone's own IPv6 prefix, but not its IPv6 routes: `ClientNets` keeps IPv4 only, and nothing added the IPv6 routes. dnsdist drops a query from
outside its ACL without an answer, so the client just times out.

## Fix

`internal/render/dnsdist.go`: each zone's `nets` also holds the IPv6 networks routed behind it. Test:
TestDNS_RDNS7_Report65_RoutedIPv6NetworkMayAsk. No golden changes (no example routes IPv6 behind a LAN). After the upgrade, `dmzctl apply`
rewrites `/etc/dmz/dns-overrides.lua` and reloads dnsdist.

Not changed: the time service's clients and the masquerade sources stay IPv4 (NTP over IPv6 from a routed network is not offered today, and
IPv6 is not translated).
