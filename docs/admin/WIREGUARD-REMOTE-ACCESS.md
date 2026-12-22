# WireGuard remote access (road warriors)

Laptops and phones that dial into the box over WireGuard and reach the LAN (and, if you allow it, the internet through the box). The
complete configuration is the snippet [vpn-remote-access.yml](../snippets/vpn-remote-access.yml); the requirements are in
[spec/vpn.md](../spec/vpn.md) (R-VPN, R-ENR) and the commands in [spec/cli.md](../spec/cli.md) (R-CLI-30 to R-CLI-32).

## How it fits together

- A **group** under `vpn:` is a network namespace on the box (`remote` below). Its WireGuard **tunnel** (`wg0`) listens on a UDP port of the
  WAN; the firewall opens that port by itself as soon as a tunnel exists.
- Each device is a **peer** of the tunnel with its own address (`10.99.0.2`, ...) and its public key. A peer without `remote_prefixes` is a
  client; one with them is a site (site-to-site, not this guide).
- A **policy** says what a client may reach. **No policy means nothing**: a tunnel without one admits the handshake and drops every packet.
  The tunnel's policy applies to every client; a peer's own `policy` replaces it for that peer.
- `to: internet` in a policy is a full tunnel: the device sends all its traffic through the box, which masquerades it to the WAN.

## 1. The tunnel (once)

    sudo dmzctl vpn init remote --tunnel wg0 --port 51820 --endpoint vpn.example.net:51820

This writes `vpn.remote` with a transit /30, the tunnel `wg0` on udp 51820, the box's tunnel address (the next free /24 in 10.99.0.0/16,
`--address` to choose) and the endpoint clients dial, and applies it (the box makes the tunnel's key). The endpoint is a name or address
that reaches the WAN from outside: the static WAN address, a dynamic DNS name ([DDNS.md](DDNS.md)) or, on a pair, the WAN VIP's name.

Then give the tunnel its DNS server and its policy in `/etc/dmz/dmzd.yml` (the policy also with `vpn policy set`, below):

```yaml
vpn:
  remote:
    tunnels:
      - name: wg0
        dns: [10.10.0.1]                  # the box's LAN address: clients resolve LAN names
        policy:
          default: deny
          rules:
            - {action: permit, to: lan, proto: tcp, ports: [22, 443]}
```

or the same from the command line:

    sudo dmzctl vpn policy set wg0 --default deny --add-rule "permit lan tcp/22,443"

`dmzctl apply`, then `dmzctl confirm` within the rollback window.

## 2. A laptop (dmz-client)

On the laptop (the `dmzd` package carries `dmz-client`; it needs `wireguard-tools`):

    dmz-client init                                   # the key pair stays on the laptop
    dmz-client request --name alice-laptop --tunnel wg0 --out alice.req

Copy `alice.req` to the box (it holds the public key only), then on the box:

    sudo dmzctl vpn request import alice.req          # prints the fingerprint
    sudo dmzctl vpn request approve alice-laptop --out alice.resp

Compare the fingerprint `approve` prints with the one the laptop shows. `approve` adds the peer with the next free address and the tunnel's
policy, applies it, and writes the response. Options: `--internet` (full tunnel for this device; it asks to confirm), `--policy default:allow`
or `default:deny` (a policy of the device's own, copied from the tunnel's, to edit later), `--ip` (a fixed address), `--psk` (a preshared key).

Back on the laptop:

    dmz-client import alice.resp                      # writes the wg-quick file
    dmz-client up wg0

On an HA pair, also `systemctl enable --now dmz-client-watch@wg0` on the laptop: it restarts a handshake that stalls after a failover.

## 3. A phone

The easy way is the web page: the **VPN** tab, **Add a device**, a name. The box makes the key pair and shows the phone's configuration as a
QR code once; scan it in the WireGuard app. The private key is in that answer only and kept nowhere on the box (R-API-31).

Without the page: create a tunnel in the phone's WireGuard app, copy its public key, then

    sudo dmzctl vpn request add --name bob-phone --pubkey 'PHONE-PUBLIC-KEY='
    sudo dmzctl vpn request approve bob-phone
    sudo dmzctl vpn client show bob-phone              # its address and the networks it routes
    sudo dmzctl vpn key show-public wg0               # the box's public key

and fill in the phone: Address = the client's address /32, DNS = the tunnel's `dns`, Peer public key = the box's key, Endpoint = the tunnel's
endpoint, Allowed IPs = the `client routes` line of `client show`, persistent keepalive 25.

## 4. Check it

    sudo dmzctl vpn status                            # tunnels, peers, last handshake, traffic
    sudo dmzctl vpn client list                       # clients, addresses, [INTERNET], own or tunnel policy
    sudo dmzctl vpn access                            # who can reach what
    sudo dmzctl vpn explain bob-phone --to 10.10.0.20 --proto tcp --port 443   # which rule decides one flow
    sudo dmzctl vpn ping remote 10.99.0.2             # from inside the namespace

No handshake: the endpoint does not reach the WAN (a NAT or ISP firewall in front of the box, the wrong name), or the keys do not match. A
handshake but no traffic: the policy (`vpn explain` says which line drops it).

## 5. Later

- Remove a device: `dmzctl vpn client rm NAME`. Replace a lost device's key: `dmzctl vpn client rotate NAME --pubkey K`.
- Change what one device may reach: `dmzctl vpn policy set NAME --peer ...` (its own policy then replaces the tunnel's).
- Rotate the tunnel's key: `dmzctl vpn key rotate wg0` ([KEY-ROTATION.md](KEY-ROTATION.md)); every client then needs the new public key.
- Firewall rules can also name the VPN zone (`remote`) like a LAN zone (R-FW-61, [firewall-rules.yml](../snippets/firewall-rules.yml)); the
  policy above is enough for remote access.
