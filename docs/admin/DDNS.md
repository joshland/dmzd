# Dynamic DNS: a name kept at the WAN address (Route53, Cloudflare)

When the WAN address comes from DHCP, dmzd can keep DNS names pointed at it. Built: **Route53** and **Cloudflare**; the rest are scheduled in
[ddns-providers.md](../dev/design/ddns-providers.md). Requirements: R-DNS-25 to R-DNS-30 ([dns.md](../spec/dns.md)); decisions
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

### 3. The entry in gateway.yml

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


`dmzctl migrate check` lists each OPNsense dynamic DNS entry as BY HAND; a Route53 or Cloudflare one gives the entry to paste. The key or token is
never copied.
