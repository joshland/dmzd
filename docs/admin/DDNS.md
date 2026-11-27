# Dynamic DNS: a name kept at the WAN address (Route53)

When the WAN address comes from DHCP, dmzd can keep DNS names pointed at it. Built: **Route53**. Next: Cloudflare; the rest are scheduled in
[ddns-providers.md](../dev/design/ddns-providers.md). Requirements: R-DNS-25 to R-DNS-27 ([dns.md](../spec/dns.md)); decision
[Q-DNS-11](../decision/Q-DNS-11.md).

## 1. An AWS key that can change only that zone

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

## 2. Put the key on the box

    sudo dmzctl secret set /etc/dmz/ddns/route53.secret

and paste `ACCESS_KEY_ID:SECRET_ACCESS_KEY` (one line, a colon between). An AWS credentials file (`aws_access_key_id = ...`,
`aws_secret_access_key = ...`) copied to that path with mode 0600 works too. The file must be root's, mode 0600.

## 3. The entry in gateway.yml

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

    sudo dmzctl apply
    sudo dmzctl ddns update        # now, instead of within 5 minutes
    dmzctl ddns status

`status` shows the WAN address, what DNS answers for each name, and the last update with Route53's answer (`PENDING <change id>` means accepted;
Route53 makes it live within a minute or so).

## How it runs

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
| `HTTP 403 AccessDenied` | the IAM policy: the zone id in its Resource, or the second statement when `zone` is left out |
| `no public Route53 hosted zone of this account holds ...` | the name is not in a zone of this account: check the spelling, or set `zone` |
| `HTTP 400 InvalidChangeBatch: ...` | Route53's own reason, for example a CNAME already holds that name |
| `the WAN wan0 has no IPv4 address yet` | the DHCP lease is not there yet; the timer tries again |

## From OPNsense

`dmzctl migrate check` lists each OPNsense dynamic DNS entry as BY HAND; a Route53 one gives the entry to paste. The key is never copied.
