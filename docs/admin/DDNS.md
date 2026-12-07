# Dynamic DNS: a name kept at the WAN address

When the WAN address comes from DHCP, dmzd can keep DNS names pointed at it. Built: **Route53** and **Cloudflare** (used in the field), and every provider in
[Other providers](#other-providers) below (R-DNS-32 to R-DNS-35: **built against each provider's documented API and unproven live**, since no
account of them has been used; the entry form, the secret files and the update job are the same as for Route53, and a provider that answers
differently than its documentation is a bug report with the answer). Requirements: R-DNS-25 to R-DNS-36 ([dns.md](../spec/dns.md)); decisions
[Q-DNS-11](../decision/Q-DNS-11.md), [Q-DNS-13](../decision/Q-DNS-13.md).

## Route53

### 1. An AWS key that can change only that zone

In IAM, make a user (or use one you have) with this policy. Replace `Z0123456789ABCDEFGHIJ` with your hosted zone's id (Route53 > Hosted zones):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": "route53:ChangeResourceRecordSets", "Resource": "arn:aws:route53:::hostedzone/Z0123456789ABCDEFGHIJ"},
    {"Effect": "Allow", "Action": "route53:ListHostedZonesByName", "Resource": "*"}
  ]
}
```

The second statement is needed only if you leave `zone` out of the entry (dmzd then finds the zone from the name). Create an access key for the user.

### 2. Put the key on the box

    sudo dmzctl secret set /etc/dmz/ddns/route53.secret

and paste `ACCESS_KEY_ID:SECRET_ACCESS_KEY` (one line, a colon between). An AWS credentials file (`aws_access_key_id = ...`,
`aws_secret_access_key = ...`) copied to that path with mode 0600 works too. The file must be root's, mode 0600.

### 3. The entry in dmzd.yml

The document needs `schema_version: 2`. Then:

```yaml
ddns:
  - provider: route53
    name: home.example.com          # the A record to keep at the WAN address
    secret_file: /etc/dmz/ddns/route53.secret
    # zone: Z0123456789ABCDEFGHIJ   # optional: the hosted zone id (else looked up)
    # ttl: 300                      # optional: 30 to 86400 seconds
  - provider: route53
    name: vpn.example.com           # more names: more entries (they may share the secret file)
    secret_file: /etc/dmz/ddns/route53.secret
```

    sudo dmzctl apply              # sends the names at once and prints each result
    dmzctl ddns status

`status` shows the WAN address, what DNS answers for each name, and the last update with Route53's answer (`PENDING <change id>` means accepted;
Route53 makes it live within a minute or so).

## Cloudflare

1. **A token.** Cloudflare dashboard > My Profile > API Tokens > Create Token > template *Edit zone DNS*; Zone Resources: your zone. That gives
   Zone / DNS / Edit. Add **Zone / Zone / Read** too, unless you set `zone` in the entry (the zone id is on the zone's Overview page).
2. **On the box:** `sudo dmzctl secret set /etc/dmz/ddns/cloudflare.secret` and paste the token.
3. **The entry** (schema 2):

   ```yaml
   ddns:
     - provider: cloudflare
       name: home.example.com
       secret_file: /etc/dmz/ddns/cloudflare.secret
       # zone: 023e105f4ecef8ad9ca31a8372d0c353   # optional
       # ttl: 300                                  # optional: 60 to 86400
   ```

   then `sudo dmzctl apply`, `sudo dmzctl ddns update`, `dmzctl ddns status`.

dmzd changes only the address and TTL of an existing A record, so a record you proxy through Cloudflare (orange cloud) stays proxied; a missing record
is created unproxied. Two A records with the same name are refused: delete the extra one. Route53 and Cloudflare entries can sit in the same list.

## Other providers

Every provider takes the same entry (`provider`, `name`, `secret_file`, `ttl`) plus the two keys below where the table says so:

- `zone`: for most REST providers the **domain** (`example.com`) the name is inside; the name may be the domain itself or a name below it.
- `options`: a mapping of text values for the provider's own settings (`options: {server: members.dyndns.org}`).

`dmzctl ddns add NAME --provider P --zone example.com --option server=... [--secret-file F] [--ttl S]` writes the entry. A missing or wrong field is refused
by `dmzctl validate` and by `ddns add`, naming the field. Put the secret with `sudo dmzctl secret set <secret_file>` (one line, the form in the table). Only
A records (IPv4) are kept; the update job, the alert AL-DDNS-1, HA behaviour and `dmzctl ddns status` are as for Route53.

| `provider` | `zone` | `options` | The secret file holds | Lowest TTL |
|---|---|---|---|---|
| `dyndns2` | not used | `server` (required): the provider's dyndns2 host | `user:password` | 30 |
| `custom` | not used | `url` (required), `method`, `body`, `content_type` | the value for `{secret}`, or `user:password` | 30 |
| `duckdns` | not used | none; the name must be under `duckdns.org` | the account token | 30 |
| `freedns` | not used | none | the record's update token | 30 |
| `freemyip` | not used | none; the name under `freemyip.com` | the token | 30 |
| `namecheap` | required: the domain | none | the domain's Dynamic DNS password | 30 |
| `dnsexit2` | not used | none | the API key | 30 |
| `njalla` | not used | none | the record's update key | 30 |
| `digitalocean` | required: the domain | none | a personal access token (domain write scope) | 30 |
| `gandi` | required: the domain | none | a personal access token with LiveDNS rights | 300 |
| `hetzner` | required: the zone | none | a project API token (Cloud API) | 30 |
| `porkbun` | required: the domain | none | `APIKEY:SECRETAPIKEY` | 600 |
| `godaddy` | required: the domain | none | `KEY:SECRET` (a production key) | 600 |
| `ionos` | optional: the zone id | none | `PUBLICPREFIX.SECRET` | 60 |
| `domeneshop` | required: the domain | none | `TOKEN:SECRET` | 60 |
| `hostinger` | required: the domain | none | an API token | 30 |
| `powerdns` | required: the zone | `server` (required, `https://host:8081`), `server_id` (default `localhost`) | the API key | 30 |
| `nfsn` | required: the domain | none | `LOGIN:APIKEY` | 180 |
| `dnsmadeeasy` | required: the domain | none | `APIKEY:SECRETKEY` | 30 |
| `dnspodcn` | required: the domain | none | `ID,TOKEN` | 600 |
| `netcup` | required: the domain | none | `CUSTOMERNUMBER:APIKEY:APIPASSWORD` (the zone's TTL is kept) | n/a |
| `azure` | required: the zone | `subscription`, `resource_group` (both required) | `TENANT:CLIENTID:CLIENTSECRET` | 1 |
| `rfc2136` | required: the zone | `server` (required, `host` or `host:port`) | `KEYNAME:SECRET` or `KEYNAME:ALGORITHM:SECRET` | 30 |

Each is built against this API; none has been tried against the real service yet:

| Provider | API the client was written against |
|---|---|
| `dyndns2` | the dyndns2 protocol (`GET /nic/update?hostname=&myip=`, basic auth); dmzd knows the hosts of DynDNS, DNS-O-Matic, No-IP, Dynu, OVH DynHost, nsupdate.info (IPv4), Securepoint spdyn, Strato, Loopia, dns.he.net, Google Domains/Squarespace, INWX and ChangeIP |
| `custom` | whatever URL you give; success is HTTP 2xx |
| `duckdns` | `https://www.duckdns.org/update?domains=&token=&ip=` |
| `freedns` | FreeDNS (afraid.org) v2, `https://sync.afraid.org/u/<token>/?address=` |
| `freemyip` | `https://freemyip.com/update?token=&domain=&myip=` |
| `namecheap` | Dynamic DNS, `https://dynamicdns.park-your-domain.com/update` |
| `dnsexit2` | `https://api.dnsexit.com/dns/ud/` (the least certain URL provider) |
| `njalla` | `https://njal.la/update/` |
| `digitalocean` | API v2, domain records |
| `gandi` | LiveDNS API v5 |
| `hetzner` | Cloud API v1, DNS zones and RRSets (written from the documented shape: the least certain of the REST providers; the old DNS Console API is not used) |
| `porkbun` | API v3 |
| `godaddy` | Domains API v1 |
| `ionos` | DNS API v1 (IPv4 only) |
| `domeneshop` | API v0 |
| `hostinger` | DNS API v1 (written from the documented shape) |
| `powerdns` | Authoritative server HTTP API v1; the certificate must be one the system trusts |
| `nfsn` | NearlyFreeSpeech.NET API, `replaceRR` with the SHA-1 request signature |
| `dnsmadeeasy` | REST API V2.0, HMAC-SHA1 request signature |
| `dnspodcn` | the legacy DNSPod API at `dnsapi.cn` (`login_token`), default line |
| `netcup` | CCP JSON API (login, infoDnsRecords, updateDnsRecords, logout) |
| `azure` | Azure DNS through Resource Manager, `api-version=2018-05-01`; service principal with **DNS Zone Contributor** on the zone |
| `rfc2136` | RFC 2136 UPDATE over TCP, TSIG (RFC 8945) with HMAC-SHA256 (default), -384 or -512 |

### Examples

```yaml
ddns:
  - provider: dyndns2                       # DynDNS, No-IP, Dynu, OVH, ...: the server is the provider's dyndns2 host
    name: home.example.net
    options: {server: dynupdate.no-ip.com}
    secret_file: /etc/dmz/ddns/noip.secret  # user:password
  - provider: duckdns
    name: myhome.duckdns.org
    secret_file: /etc/dmz/ddns/duckdns.secret
  - provider: digitalocean
    name: home.example.com
    zone: example.com
    secret_file: /etc/dmz/ddns/do.secret
  - provider: azure
    name: home.example.com
    zone: example.com
    options: {subscription: 00000000-0000-0000-0000-000000000000, resource_group: dns-rg}
    secret_file: /etc/dmz/ddns/azure.secret # tenant:client id:client secret
  - provider: rfc2136                       # your own BIND or Knot
    name: home.example.com
    zone: example.com
    options: {server: ns1.example.com}
    secret_file: /etc/dmz/ddns/tsig.secret  # keyname:base64 secret (or keyname:hmac-sha512:base64 secret)
  - provider: custom                        # any provider whose update is one https request
    name: home.example.com
    options:
      url: 'https://dyn.example.org/update?host={name}&ip={ip}&key={secret}'
    secret_file: /etc/dmz/ddns/custom.secret
```

### dyndns2

The answer words are `good` and `nochg` (success); `badauth` (wrong user or password, also any HTTP 401), `nohost` (the name is not in the account), `notfqdn`,
`numhost`, `abuse` (the account is blocked), `badagent`, `dnserr`, `911` (the provider has a problem; the timer tries again) are shown with their meaning.
Some providers (dns.he.net) take the record's own key as the password and the host name as the user name.

### custom URL

`{ip}`, `{name}`, `{ttl}`, `{secret}` (the first line of the secret file) and `{user}` and `{password}` (the secret file as `user:password`) are replaced in the
`url` (query-escaped) and in the `body` (as they are). The URL must be https, must not hold credentials before the host, and may not use a placeholder in the host
part. `method` is `GET` (default), `POST` or `PUT`. Success is any HTTP 2xx; the answer's text is not shown (it may hold the secret). Use it for a provider that is
not in the table: copy the update URL from the provider's documentation and put its token in the secret file, not in `gateway.yml`.

### Not built

`cloudns`, `allinkl`, `dinahosting`, `dondominio`, `yandex`, `ionos-v6` and the OPNsense services whose update address is not known (`easydns`, `zoneedit1`,
`dnspark`, `dslreports1`, `regfishde`, `servercow`, `sitelutions`, `woima`, `mythicdyn`, `keysystems`, `1984`, `nsupdatev6`): use `custom` with the URL from the
provider's documentation where the update is one request, else keep that name updated another way.

### RFC 2136 (your own DNS server)

On BIND, make a key with `tsig-keygen dmzd-key` and allow it to update the name: `update-policy { grant dmzd-key name home.example.com. A; };` in the zone.
Put `dmzd-key:<the secret from the key block>` in the secret file. The update goes over TCP to the server's port 53 (or the `:port` in `server`) and
needs the clocks of both machines to agree within five minutes. dmzd replaces the whole A RRset of the name in one update. An answer that is not signed
with the key is refused even when it says success.

## How it runs

You never start or inspect the unit yourself:

- **An apply** that adds, removes or changes a name (or turns dynamic DNS on) sends the names at once and prints each name's result.
- **A new WAN address** (a new DHCP lease, or an HA failover) is sent within seconds: the daemon notices it and starts the update.
- **A failure** raises the alert **AL-DDNS-1** after 15 minutes, with the provider's answer as the reason (`dmzctl alerts`, the metrics,
  Alertmanager); `dmzctl doctor` shows it at once in its `ddns` line. A stopped timer is AL-SVC-1.

On and off:

```yaml
ddns:
  enabled: false                   # the names stay here; nothing is sent, the timer is removed
  names:
    - provider: route53
      name: home.example.com
      zone: Z0123456789ABCDEFGHIJ
      secret_file: /etc/dmz/ddns/route53.secret
```

`sudo dmzctl ddns disable` and `sudo dmzctl ddns enable` write that for you. The plain list form above still works and means on;
`ddns add`, `remove`, `enable` and `disable` write this map form.

The details:

- `dmz-ddns-update.timer` runs `dmzctl ddns update --if-changed` one minute after boot and every 5 minutes: a name is sent only when the WAN address
  changed since its last good update, or when that update failed.
- On an HA pair the timer runs on both nodes and only the active node (MASTER) sends; with a WAN VIP the names get the VIP.
- The state is `/var/lib/dmz/ddns.json`. The key never appears in output, logs or state.
- Only IPv4 (A records) for now.

## When it fails

| Message | What to do |
|---|---|
| `secret_file ...: no such file` | step 2 |
| `mode 0644; it must be 0600` | `sudo chmod 600 /etc/dmz/ddns/route53.secret` |
| Cloudflare `HTTP 403: 10000 Authentication error` | the token: its permissions and zone resources (step 1) |
| `HTTP 403 AccessDenied ... ListHostedZonesByName; this key may not look the zone up` | set `zone` in the entry (the hosted zone id; `dmzctl ddns remove <name>`, then `dmzctl ddns add <name> --provider route53 --zone <id>`), or add the second statement |
| `HTTP 403 AccessDenied` (other) | the IAM policy: the zone id in its Resource |
| `no public Route53 hosted zone of this account holds ...` | the name is not in a zone of this account: check the spelling, or set `zone` |
| `HTTP 400 InvalidChangeBatch: ...` | Route53's own reason, for example a CNAME already holds that name |
| `the WAN wan0 has no IPv4 address yet` | the DHCP lease is not there yet; the timer tries again |

## From OPNsense

    umask 077; tools/opnsense-ddns.py config.xml > ddns.sh      # from the dmzd source tree; reads the export, changes nothing
    less ddns.sh; sudo sh ddns.sh; shred -u ddns.sh

The script has one `dmzctl ddns add ... --no-apply` per Route53 or Cloudflare name (with the export's zone id and TTL), the entry's secret file
written from the export's username and password (Cloudflare: the password as the token), or a `dmzctl secret set` that asks for it when the export
has none, and one `dmzctl apply` at the end. Other providers are listed as comments. The script holds those credentials, hence the umask and the
shred; `--no-secrets` copies none and asks for every key. By hand: `sudo dmzctl ddns add home.example.com --provider route53`, and
`sudo dmzctl ddns remove home.example.com`.


`dmzctl migrate check` lists each OPNsense dynamic DNS entry as BY HAND; one of a provider above gives the entry to paste (a dyndns2 service with its
server, a zone-scoped provider with the registered domain guessed from the name: check it, a required option as an upper-case placeholder to replace). The key
or token is never copied. `tools/opnsense-ddns.py` still writes commands for Route53 and Cloudflare only.
