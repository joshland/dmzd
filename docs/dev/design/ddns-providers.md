# Dynamic DNS providers: the inventory and when each is built

Decision: [Q-DNS-11](../../decision/Q-DNS-11.md) (one `ddns:` list, one entry form, the active node updates, the secret in a file). Owner,
2026-11-26: "All I care about is Route53 at the moemnt, but we should look gofr more of them.  All types should be in next or next-next".

## Source

The service list of OPNsense's `os-ddclient` plugin (model `DynDNS.xml` 1.5.1, read 2026-11-26), the service types a migrated box can carry, plus
the plugin's native modules that the list does not name yet (`allinkl`, `aws`, `azure`, `domeneshop`, `hostinger`, `netcup`, `powerdns`). The
protocol column is what each family is expected to speak; **each provider's API is checked against its own documentation before its client is
written**, and every client is tested against a stub server.

## Families and schedule

| Family | Providers (OPNsense service ids) | Client | When |
|---|---|---|---|
| AWS Route53 | `aws` (Route53) | the Route53 API, SigV4 signed on the standard library (Q-DNS-11) | **built** (2.0.9, R-DNS-25 to R-DNS-27; [admin/DDNS.md](../../admin/DDNS.md)) |
| Cloudflare | `cloudflare` | the Cloudflare v4 API (token) | **built** (2.0.10, R-DNS-28) |
| dyndns2 (`GET /nic/update`, basic auth) | `dyndns2` (DynDNS.com), `dns-o-matic`, `noip`, `dynu`, `ovh` (DynHost), `nsupdatev4`/`nsupdatev6` (nsupdate.info), `spdyn`, `strato`, `loopia`, `easydns`, `he-net` (dns.he.net), `googledomains`, `zoneedit1`, `dnspark`, `dslreports1`, `regfishde`, `servercow`, `sitelutions`, `woima`, `changeip`, `mythicdyn`, `keysystems`, `inwx`, `1984` (`hosting1984`) | one client, `options.server` per provider (a table of known endpoints for the migrator: `Dyndns2Servers`); the ones whose endpoint is not known to be dyndns2 (`easydns`, `zoneedit1`, `dnspark`, `dslreports1`, `regfishde`, `servercow`, `sitelutions`, `woima`, `mythicdyn`, `keysystems`, `1984`, `nsupdatev6`) stay BY HAND or use the custom URL | **built** (2.1.x, R-DNS-32) for dyndns2, dns-o-matic, noip, dynu, ovh, nsupdatev4, spdyn, strato, loopia, he-net, googledomains, inwx, changeip; unproven live |
| Custom URL | `custom` (GET/POST/PUT with the address in the URL or body) | one client, the URL template | **built** (R-DNS-32); unproven live |
| Token in the URL (provider GET) | `duckdns`, `freedns`, `freemyip`, `namecheap`, `dnsexit2`, `cloudns`, `njalla`, `allinkl`, `dinahosting`, `dondominio`, `yandex` | per provider, a few lines each | **built** (R-DNS-33): `duckdns`, `freedns`, `freemyip`, `namecheap`, `dnsexit2`, `njalla`; **not built**: `cloudns`, `allinkl`, `dinahosting`, `dondominio`, `yandex` (use `custom`); unproven live |
| Provider REST API (record by id) | `digitalocean`, `gandi` (LiveDNS), `hetzner`, `porkbun`, `godaddy`, `ionos-v4`/`ionos-v6`, `netcup`, `domeneshop`, `hostinger`, `dnsmadeeasy`, `nfsn`, `dnspodcn`, `azure` (Azure DNS) | per provider, sharing the Route53/Cloudflare shape: find the record, compare, replace | **built** (R-DNS-34) except `ionos-v6`; unproven live |
| RFC 2136 (TSIG nsupdate) | your own BIND, Knot or PowerDNS (`powerdns` has an HTTP API as well) | DNS UPDATE with TSIG on the standard library | **built** (R-DNS-35, `rfc2136`; `powerdns` HTTP API is in R-DNS-34) |
| HE tunnel endpoint | `he-net-tunnel` | built: R-HE-5, R-HE-6 (the 6in4 update) | done |

## Rules for every family

- The same entry form, change detection (`--if-changed` on the WAN hook and timer), HA rule and `secret_file` (R-SEC-41) as Q-DNS-11.
- The migrator maps an OPNsense entry once its family's client is built; until then it is a BY HAND row of `migrate check`, naming the family.
- A provider that turns out to need something the entry form lacks gets a decision record before its client is written.
