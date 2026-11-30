# INV-3: IPv6 through the LAN stalls after a reboot

- **Status:** open (needs a scheduled outage for the capture)
- **First seen:** 2026-11-25, field unit
- **Promote to:** a bug report once the capture shows where the packets stop

A troubleshooting plan for one field symptom (2026-11-25), still open: after the box reboots, IPv4 through it works at once, but IPv6
from a router behind the LAN (a ping sourced from the router's LAN address to an internet address) fails for a minute or two, then
works. The capture in [Step 2](#step-2-the-capture-during-a-reboot) needs a reboot, so it needs a scheduled outage.

Placeholders: `<lan>` the box's LAN device, `<box-lan-v6>` its LAN IPv6 address, `<router-lan-v6>` the LAN router's address on the
same /64, `<tunnel>` the 6in4 device (`he-<wan>`), `<vmid>` and `<bridge>` the hypervisor's VM id and LAN bridge.

## What is already known

| Checked | Result |
|---|---|
| The box's own IPv6, after the boot | works: tunnel up, default route via the tunnel, `ping -6 -I <box-lan-v6> 2001:4860:4860::8888` answers, the broker update is accepted |
| dmzd's firewall and routes | fine: the forward chain lets `<lan>` out to `<tunnel>`; `<router-lan-v6>` is inside an accepted source prefix and on a connected /64; `apply --check` shows no change |
| The router's IPv6 default route | static, via `<box-lan-v6>`, unchanged for weeks |
| The router's neighbour entry for the box | the box's MAC, `STALE` while it fails, `REACH` once it works |
| The 6in4 tunnel's local address (a DHCP WAN starts the tunnel with `local any` until the 1-minute update timer re-points it) | **ruled out**: `ip tunnel change <tunnel> local any` with a ping running did not interrupt it |
| Hypervisor bridge multicast snooping without a querier (Proxmox: snooping on, querier off, on the LAN bridge) | **ruled out as the whole cause**: with snooping off on the LAN bridge the stall remained. No per-VM firewall bridge (`fwbr…`) is in the path; the WAN bridge still snoops, but 6in4 is IPv4 unicast |
| The router's MLD snooping | the router showed none |

Optional, harmless, and removes neighbour discovery from one direction: a static neighbour entry on the router for the box (Cisco:
`ipv6 neighbor <box-lan-v6> Vlan<n> <box lan MAC>`). The box's LAN MAC is fixed in the VM config; update the entry if the NIC changes.

## Step 1: before the outage

Answer one question first, because it changes the plan: is the symptom **a hard failure** for a minute or two after a boot (pings
time out), or **IPv6 slow in general** (pages load slowly, at any time)? This plan is for the first. The second points at the path
MTU over the tunnel instead (`dmzctl doctor` checks `mtu.internet` and the MSS clamp).

Install a 5-minute boot capture on the box (temporary; Step 4 removes it). `tcpdump` must be installed.

```
sudo tee /usr/local/sbin/v6boot.sh >/dev/null <<'EOF'
#!/bin/sh
out=/var/log/v6boot/$(date +%Y%m%dT%H%M%S); mkdir -p "$out"
timeout 300 tcpdump -ni any -s 200 -w "$out/v6.pcap" ip6 2>"$out/tcpdump.err" &
i=0; while [ $i -lt 300 ]; do
  echo "== uptime $(cut -d' ' -f1 /proc/uptime)"
  ip -6 -br addr; ip -6 neigh; ip -6 route show default
  sysctl -n net.ipv6.conf.all.forwarding net.ipv6.conf.<lan>.forwarding 2>&1
  i=$((i+1)); sleep 1
done > "$out/state.txt" 2>&1
wait
EOF
sudo chmod 755 /usr/local/sbin/v6boot.sh
sudo tee /etc/systemd/system/v6boot.service >/dev/null <<'EOF'
[Unit]
Description=temporary: IPv6 boot capture (5 min)
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target
Wants=network-pre.target
[Service]
Type=simple
ExecStart=/usr/local/sbin/v6boot.sh
[Install]
WantedBy=sysinit.target
EOF
sudo systemctl daemon-reload && sudo systemctl enable v6boot.service
```

## Step 2: the capture during a reboot

1. Note the time, then `sudo reboot` the box.
2. As soon as it goes down, start a ping on the LAN router and leave it running until IPv6 answers again (Cisco):

       ping ipv6 2001:4860:4860::8888 source Vlan<n> repeat 1000 timeout 1

3. Note how many pings failed after the box was back, and the wall-clock time the first one answered.

Expected outage: the reboot itself plus the stall, a few minutes. IPv4 returns as soon as the box is up.

## Step 3: collect

Wait until 5 minutes after the boot (the capture stops by itself), then:

```
sudo tar -C /var/log -czf /tmp/v6boot.tgz v6boot && sudo chmod 644 /tmp/v6boot.tgz
```

Copy it to the workstation into `bug_reports/dmz-diag-v6boot/` (git-ignored: it holds addresses), with the router's ping output and
the times from Step 2.

## Step 4: remove the capture

```
sudo systemctl disable v6boot.service && sudo rm /etc/systemd/system/v6boot.service /usr/local/sbin/v6boot.sh
```

## What the capture answers

`state.txt` is one record a second: when `<lan>`'s IPv6 address stops being `tentative` (duplicate address detection), when the default
route through the tunnel appears, when forwarding is on, and when a neighbour entry for `<router-lan-v6>` appears and in which state.
`v6.pcap` shows the first of the router's pings to reach the box and what the box did with it: forwarded out `<tunnel>`, answered by
the far end, the reply sent back on `<lan>`, and every neighbour solicitation and advertisement between the box and the router.

| What the capture shows | Where it stops |
|---|---|
| no ping from the router on `<lan>` during the stall | before the box: the router or the bridge between them |
| pings in on `<lan>`, nothing out on `<tunnel>` | inside the box: compare with the address, route and forwarding records of the same second |
| out on `<tunnel>`, no reply | upstream, at the tunnel broker |
| the reply on `<tunnel>`, then neighbour solicitations for `<router-lan-v6>` unanswered | the box cannot resolve the router: neighbour discovery on the LAN segment |

The finding goes in a bug report if dmzd is the cause, or into the skill's troubleshooting reference if the cause is outside it.
