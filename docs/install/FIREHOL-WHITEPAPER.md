# From a hand-built FireHOL cluster to dmzd

A white paper on replacing a pair of hand-built Linux firewalls (FireHOL, keepalived, conntrackd, HAProxy) with a dmzd split-ha pair. The old boxes are **replaced, not converted in place**.

The pair described here is the one dmzd grew out of. Its names and addresses are changed: everything below uses documentation ranges. The findings come from its archived configuration files, not from the running boxes.

**Status, 2026-12-18.** The replacement has not been done yet. split-ha is provisional: its failover is proven on the local virtual-machine bed (`tests/vm/flow.py S1`), and its first field round is still to come. The contained HAProxy is built since 2.5.3 (`firewall.publish`, [Q-FW-20](../decision/Q-FW-20.md), R-FW-47 to R-FW-50), proven on the bed (`tests/vm/flow.py S2`) and on rig 1 (phase SP).

## 1. Summary

- The old design was sound: two working nodes, each with its own public address, each able to carry the other's. dmzd keeps it as [split-ha](../spec/split-ha.md).
- What failed was the assembly. Four tools, configured by hand on two boxes, had no shared idea of what the cluster was. The files had drifted apart, and several faults were invisible until read side by side.
- dmzd replaces FireHOL, keepalived and the conntrackd setup with one validated configuration. Most of the old rules carry over directly.
- One function needed new work: HAProxy sends several host names on one public address to different servers. dmzd now does that itself, on the firewall and contained (`firewall.publish`, section 8).

## 2. Why this cluster existed

The owner wanted a Linux firewall, not pfSense or OPNsense: ordinary Linux tools, readable configuration and no appliance around them. The cluster also had to avoid wasting public addresses.

A conventional VIP pair uses three public addresses to offer one: one per node and one shared. One node then waits while the other works. This cluster used two public addresses and got two working firewalls.

| | Conventional VIP pair | This cluster, and split-ha |
|---|---|---|
| Public addresses used | 3 | 2 |
| Public addresses clients can use | 1 | 2 |
| Nodes carrying traffic | 1 | 2 |
| After one node fails | the other carries everything | the other carries everything |

```
                ISP segment
       203.0.113.10      203.0.113.11
            |                  |
       +----+----+        +----+----+
       |  fw-a   |========|  fw-b   |     each takes the other's
       +----+----+  state +----+----+     addresses when it fails
            |                  |
        10.30.0.6          10.30.0.7
                    LAN
```

## 3. The old stack

| Tool | Its job |
|---|---|
| keepalived | Moved four addresses: a public and a LAN address for each node |
| conntrackd | Copied the connection table between the nodes |
| FireHOL | Packet filter, source NAT, port forwards |
| HAProxy | Shared each public address between servers, by host name; TLS passed through unopened |
| systemd-networkd | Node addresses and static routes |

Each is a reasonable choice. Nothing connected them.

## 4. What the files showed

| # | Finding | Effect |
|---|---|---|
| 1 | The two FireHOL files differed. One node forwarded a set of media ports; on the other the same lines were commented out | A service worked or not depending on which node held the address. Here, the node that normally held it was the one without the forwards |
| 2 | Public and LAN addresses were four independent elections | A node could hold a public address without its matching LAN address, and black-hole that traffic |
| 3 | Each LAN virtual address was also a fixed address on its home node's NIC | If the peer took it while the home node was still up, both held it |
| 4 | keepalived did not check HAProxy | A node with a dead proxy kept its addresses |
| 5 | conntrackd's settings were in a file its standard unit does not read, and used TCP where FireHOL opened only UDP | State sync probably never worked, so a failover would drop connections |
| 6 | Two port forwards had the NAT rule but no rule to let the traffic through | They did nothing, without any error |
| 7 | HAProxy listened on a port FireHOL did not open | The same: no error, no service |
| 8 | A static route was written with host bits set | It covered a far larger network than it appeared to |

Findings 1, 5, 6 and 7 share a cause: **one intention was written in two places, and only one was right.** More care does not fix that. Writing it once does.

### Why FireHOL was abandoned

FireHOL's language is pleasant for a simple host. This cluster outgrew it:

- VRRP and broadcast handling needed raw `iptables` lines beside the FireHOL rules, with comments recording what that version would accept.
- A port forward is two statements, a NAT rule and a router rule, and nothing checks that they agree (finding 6).
- It has no notion of a peer. Keeping two nodes alike was left to a template, and the template did not manage it (finding 1).

## 5. What dmzd does differently

| Finding | dmzd |
|---|---|
| 1 | Shared policy is one file, `dmzd.yml`, the same on both nodes; `dmzctl ha sync push` sends it to the peer |
| 2 | A **slice** holds a node's public and LAN addresses, and they move together |
| 3 | A node has no IPv4 address of its own on the WAN or LAN (R-SPLIT-12): every one there belongs to a slice |
| 4 | Both nodes run the proxy and listen on every published address all the time, so a slice never waits for it; a proxy that is down is alert AL-SVC-1, and never moves a slice (R-FW-49) |
| 5 | dmzd writes the conntrackd configuration and the firewall rule that admits it |
| 6 | One `port_forwards` entry renders both the NAT rule and the filter rule |
| 7 | One `firewall.publish` entry renders the proxy's ports and the firewall rule that opens them, for that address only (R-FW-47) |
| 8 | A route whose destination is not a proper network address is refused |

split-ha's election is dmzd's own, not keepalived's. A returning node waits 300 s before it takes its slice back, so a reboot does not move clients twice in a minute.

## 6. Translating the rules

| Old | dmzd | Notes |
|---|---|---|
| keepalived instances | `ha.slices` | One slice per node |
| `snat4 to P src H` | `firewall.snat: {from: H/32, wan_ip: P}` | For servers with static addresses. DHCP clients get their slice's address automatically |
| `dnat4` plus a router rule | `firewall.port_forwards` | One port or a range (`port: 50000-50059`) per entry; `from` limits the sources |
| `router lan2wan ... route all accept` | `firewall.lan_to_wan: allow` | |
| `server ssh accept` on the LAN | `firewall.lan_to_local` | |
| `server X accept` on the WAN | `firewall.wan_to_local` | `icmp` and `ssh` only |
| A custom LAN service | `firewall.local_ports` | Opens the port; the service itself is not dmzd's |
| `[Route]` in networkd | `routes` | |
| VRRP, conntrackd and broadcast rules | none | dmzd renders what it needs |
| `blacklist` | **no equivalent found** | |
| HAProxy (TLS by name) | `firewall.publish` | TLS passed through by SNI; port 80 only for Let's Encrypt, everything else is redirected to https (section 8) |

Do not translate line by line. Ask of each rule whether it works today and whether anyone needs it. In this cluster two forwards had never worked, and ssh was open to the internet. The first need no replacement, and the second should be a fresh decision.

### A worked example

`node.yml` on fw-a. On fw-b change the hostname, the MAC addresses, `role` (to `secondary`), and swap the HA link's `address` and `peer`.

```yaml
schema_version: 2
hostname: fw-a
wan:
  match: {mac: "02:00:00:00:01:01"}
  name: wan0
  mode: gateway
  network: 203.0.113.0/26
  gateway: 203.0.113.1
  dns: [9.9.9.9]
lan:
  match: {mac: "02:00:00:00:01:02"}
  name: lan0
  mode: flat
  network: 10.30.0.0/24
  dns: {enabled: false}       # this LAN has its own; on by default
ha:
  enabled: true
  mode: split
  role: primary
  interface:
    match: {mac: "02:00:00:00:01:03"}
    name: ha0
    address: 192.168.255.1/30
  peer: 192.168.255.2
  vrid: 51
  auth_pass_file: /etc/dmz/ha/vrrp.secret
  sync_key_file: /etc/dmz/ha/sync.key
  slices:
    - {name: a, owner: primary,   lan: {lan0: 10.30.0.6/24}, wan: 203.0.113.10/26}
    - {name: b, owner: secondary, lan: {lan0: 10.30.0.7/24}, wan: 203.0.113.11/26}
```

`dmzd.yml`, the same on both nodes:

```yaml
schema_version: 2
firewall:
  lan_to_wan: allow
  wan_to_local: [icmp]
  lan_to_local: [ssh, icmp]
  port_forwards:
    - {proto: tcp, port: 5349, to: 10.30.0.21, wan_ip: 203.0.113.11}
  snat:
    - {from: 10.30.0.20/32, wan_ip: 203.0.113.10}
    - {from: 10.30.0.21/32, wan_ip: 203.0.113.11}
routes:
  - {to: 10.40.0.0/16, via: 10.30.0.1}
zones:
  lan0:
    dhcp: {enabled: false}    # this LAN has its own; on by default
```

**Check each server's default gateway first.** A forwarded connection must return through the node that forwarded it, so a server published on slice b needs slice b's LAN address as its gateway. (A proxied server does not: it answers the proxy on the LAN.)

## 7. Replacing the boxes

The new pair is built beside the old one and swapped in. The old boxes stay unchanged, so they are the way back.

The two pairs **must never be connected at the same time**. They use the same addresses, and their elections do not understand each other. For the same reason, do not swap one node at a time.

1. **Record what is live.** Files are not enough: on each old node save `ip addr`, `ip route`, `nft list ruleset` or `iptables-save`, and `conntrackd -s`. Include any script keepalived calls. List each published service, and test each from outside.
2. **Decide rule by rule** (section 6). Write down what is dropped and why.
3. **Prepare the hardware.** Each node needs three interfaces: WAN, LAN and a direct link to its peer. A node holding no slice has no IPv4 address on the WAN or LAN, so have a console.
4. **Build on an isolated network.** Install both nodes, write the final configuration and run `dmzctl validate` and `dmzctl apply --check`. Put a stand-in for the ISP's gateway and one or two clients beside them.
5. **Run the failover tests** in [SPLIT-HA-FIELD.md](../admin/SPLIT-HA-FIELD.md), with a long-lived connection open. Do not go on until they pass.
6. **Swap.** In a maintenance window, shut the old pair down and unplug it, then connect the new pair and start both nodes together. Stopping keepalived is not enough, because of finding 3.
7. **Check from outside and inside.** Test every service on the list, and the public address each server leaves from. If an address does not answer, suspect a stale ARP entry at the ISP first.
8. **Fail over once, on purpose,** before the window closes.
9. **Keep the old pair** unplugged and intact until the new one has run through a normal week and a planned reboot.

**To go back:** unplug the new pair, then connect and start the old one. Never in the other order.

## 8. HAProxy: publishing by name

A packet filter sees addresses and ports. It cannot send `app.example.org` to one server and `media.example.org` to another when both arrive on the same address and port 443. Something has to read the name, and here that was HAProxy. It read the name from the start of the TLS connection and passed the rest through unopened, so the firewalls held no certificates.

### Is it a good idea inside dmzd?

**For:**

- Sharing few public addresses between many services is the same aim that led to split-ha.
- Findings 4 and 7 are exactly the faults that come from a proxy the firewall does not know about.
- The need is narrow: host name in, server out.

**Against:**

- It puts a program that parses internet traffic on the firewall itself. The packet filter alone has no such exposure.
- HAProxy is large, and each option exposed becomes one dmzd must validate, test and support.
- Failover is weaker. conntrackd can preserve a forwarded connection, but a proxied one ends inside HAProxy and is lost with its node. Clients must reconnect. That was equally true of the old cluster.

Lost sessions are acceptable here: most web traffic reconnects without the user noticing.

### The direction: on the firewall, narrow and contained

A proxy on a separate LAN machine would keep the firewall simpler, but it would add a machine that both public addresses depend on, or a second cluster to protect it. The old pair did this work on the firewalls, and the new pair should too.

The feature stays **narrow**: publish by TLS host name, with TLS passed through, no certificates and no free-form HAProxy configuration. Port 80 serves one purpose: Let's Encrypt checks go to the server that asked for the certificate, and everything else is redirected to HTTPS.

It is also **contained**, on the assumption that a program reading internet traffic may one day be taken over:

- systemd opens the public ports and hands them over, so HAProxy runs with no privileges at all.
- The firewall lets it connect only to the published servers and ports, not to the rest of the LAN.
- It cannot read dmzd's keys, and it holds none of its own.
- Its memory, tasks and connections are limited, so a flood on the proxy does not stop the failover election.

The same hand-over keeps a good property of the old cluster. There, `net.ipv4.ip_nonlocal_bind = 1` let HAProxy on both nodes listen on every public address all the time, held or not, so nothing had to start at failover. dmzd gets the same result with systemd's `FreeBind=yes`, which applies to the proxy's own sockets and not to every program on the firewall. A first trial outside dmzd confirmed this, and the outbound limit. The results, the remaining choices and the limits are in [Q-FW-20](../decision/Q-FW-20.md).

### As built (2.5.3)

Each public address lists the names it serves, in `dmzd.yml` beside the other firewall keys ([docs/snippets/publish.yml](../snippets/publish.yml)):

```yaml
firewall:
  publish:
    - wan_ip: 203.0.113.11            # slice b's WAN address
      ports: [443, 32400]
      hosts:
        - {name: "*.media.example.org", to: 10.30.0.21, to_port: 32400}
        - {name: app.example.org, to: 10.30.0.21, acme_port: 80}
```

A name with `acme_port` also opens port 80 on that address, for Let's Encrypt only. The old cluster's per-backend health checks and its plain-HTTP routing by
`Host` header have no equivalent: a connection to a server that is down is closed, and plain HTTP gets a redirect. The limits (R-FW-47, R-FW-48): IPv4 only; a
LAN client reaches a published name through split DNS; HTTP/3 is not published; there is no AppArmor or SELinux profile of dmzd's own for the proxy yet.

## 9. Open before the cutover

- The first field round of split-ha.
- Blocking a source address, if the old `blacklist` line is still wanted.

## 10. Lessons

1. **Compare the two nodes' files.** It took minutes and found the worst fault.
2. **Write each intention once.** Most of the faults were two statements that should have been one.
3. **Addresses that depend on each other must move together.**
4. **Test failover on a schedule.** Most of these faults show only when a node fails.
5. **A rule that does nothing looks the same as one that works.** Test from outside.
