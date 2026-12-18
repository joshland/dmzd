# Time: chrony on the host, NTP for the LAN zones

Area: **R-TIME**. Decision: [Q-TIME-1](../decision/Q-TIME-1.md) (owner, 2026-11-13, with its two amendments and the owner's note on the shared-WAN standby). The box manages its own
clock with chrony and serves NTP to its LAN zones. Rendered output: `/etc/chrony.conf` and, in a shared-WAN pair, the role files below (goldens of the schema 2 examples);
the DHCP option is in [dhcp.md](dhcp.md) (R-DHCP-5), the input rule in [firewall.md](firewall.md) (R-FW-39), the finding in
[../ALERT-CATALOGUE.md](../admin/ALERT-CATALOGUE.md) (AL-TIME-1). Peer clock drift of an HA pair (an error, measured from a time token in the HA frames) is a separate work item and
is specified with the HA frames ([ha.md](ha.md), [../contracts/ha-guard.md](../contracts/ha-guard.md)), not here.

## 1. The service and its keys

**R-TIME-1** (built, gap; TestTime_RTIME1_SchemaOneRendersNothing, TestTime_RTIME1_Keys; Q-TIME-1) The time service shall be a **schema 2** feature. A schema 2 document renders chrony
whatever it says: chrony always runs, the host's clock is always managed, and there is no switch to turn it off. A `time` section that tries (`time.enabled`) is refused:
`time.enabled: the time service cannot be disabled (Q-TIME-1); override the upstream list with time.servers`. The keys are `time.servers`, `time.tz` (R-TIME-17), `lan[].ntp.enabled` and
`lan[].dhcp.ntp_servers` (JSON Schema fragment `internal/config/schema_v2.json`; `reference/gateway.schema.json` is the owner's and does not carry them, and no reference example sets
them: the examples get the defaults). All three are refused in a schema 1 document (`needs schema_version: 2`). **Gap:** a schema 1 document renders no time configuration (no
chrony file, no UDP 123 rule, no option 42; the system TZ of R-TIME-17 is rendered for it, at its default): its goldens did not have any, and the formula's schema is closed. The owner's decision is silent on schema 1; it is a deviation row
([../DEVIATIONS.md](../dev/DEVIATIONS.md)) and a reason to move to schema 2.

**R-TIME-2** (built; TestTime_RTIME2_RTIME3_ServersAndFile, TestTime_RTIME1_Keys; Q-TIME-1) `time.servers` shall be the host's upstream list, the only thing the admin can override of the
host's own time management. An entry is a host name or IP address (a plain string: a `server` source), or a mapping `{host, pool: bool, nts: bool}` (`pool` makes a `pool` source,
`nts` adds NTS). Absent or empty, the default list applies: the pool `2.pool.ntp.org` and `time.cloudflare.com` with NTS. Every source is written with `iburst`. Host names are lower
case DNS names; a malformed entry is a validation error (`time.servers[<i>]: ...`). The section's other key, `time.tz`, is not chrony's: it is the system's TZ (R-TIME-17).

**R-TIME-3** (built; TestTime_RTIME2_RTIME3_ServersAndFile; goldens of the schema 2 examples) With a schema 2 document the plan shall install `/etc/chrony.conf` (root:root 0644, component
`time`, notify `restart chrony`), add the package `chrony`, and converge `chronyd.service` enabled and started (component `time`). The file is written from the model, in this order:
the source lines (or, in a shared-WAN pair, `sourcedir /run/dmz/chrony-sources.d`, R-TIME-11), `driftfile /var/lib/chrony/drift`, `ntsdumpdir /var/lib/chrony` (only when a source uses
NTS), `makestep 1.0 3`, `rtcsync`, `local stratum 10 orphan` (R-TIME-4), then `allow <network>` per served zone network (R-TIME-5) or `port 0`. The plan owns
`/etc/dmz/time/*`, `/usr/lib/dmz/time/*` and the chronyd drop-in so that a node that leaves a shared WAN loses them. There is no validate command: a chrony config check was not available
where this was written (`chronyd -p` is the candidate; see section 5). The unit is `chronyd.service` and the file is `/etc/chrony.conf` on Arch and Fedora; on Debian (R-APPLY-3, Q-PKG-9) the unit is `chrony.service` (`chronyd.service` is
only its alias), the drop-in is under `chrony.service.d/`, and the file is `/etc/chrony/chrony.conf` (`chronyd -p` reads only that one); Debian's chronyd profile reads the sources
directory through R-SEC-50 (TestRender_RAPPLY3_DebianFamily).

**R-TIME-4** (built; TestTime_RTIME2_RTIME3_ServersAndFile) The node shall keep the LAN consistent when it has no source: `local stratum 10 orphan`. A node that cannot reach any upstream serves its
own clock at stratum 10, the clients keep one time among them, and the standby of a pair that cannot reach the active node does the same; chrony prefers any real source as soon as one is
reachable. `dmzctl doctor` says when this is the state (R-TIME-13).

## 2. Serving the LAN

**R-TIME-5** (built; TestTime_RTIME5_RTIME6_PerZoneServingAndInputRule, TestTime_RTIME1_Keys) The host shall serve NTP to a LAN zone's clients by default. `lan[].ntp.enabled: false` (schema 2)
switches it off for one zone. A zone is **served** when it is not switched off. chrony gets one `allow <network>` for every network of every served zone (the primary and the secondary
addresses' networks); with no served zone it gets `port 0` and the NTP server port is closed (chrony still syncs the host as a client). The key is independent of the zone's `to_local`
service list (`ntp` is not a service name: the list governs what the zone may reach on the box by the generic rules, and R-TIME-6 is the one rule that follows `ntp.enabled`).

**R-TIME-6** (built; TestTime_RTIME5_RTIME6_PerZoneServingAndInputRule; golden etc__dmz__nftables.nft of the schema 2 examples) UDP 123 shall be accepted on input from served zones only, never from the
WAN, the underlay or a tunnel: [firewall.md](firewall.md) R-FW-39.

**R-TIME-7** (built; TestTime_RTIME7_RTIME8_RTIME9_Option42; golden etc__kea__kea-dhcp4.conf) DHCP option 42 (`ntp-servers`) shall be rendered for every served zone with the zone's service address (the
VIP under HA, `Lan.ServiceIP`), unless R-TIME-8 gives the zone's own list: [dhcp.md](dhcp.md) R-DHCP-5 item 4.

**R-TIME-8** (built; TestTime_RTIME7_RTIME8_RTIME9_Option42, TestTime_RTIME1_Keys) `lan[].dhcp.ntp_servers` (schema 2, a non-empty list of IPv4 addresses: option 42 carries addresses) shall be the
admin's own option 42 for the zone: it replaces the generated one and is **always honoured**, whatever `ntp.enabled` says. The decision names the override as "the admin's own server list".

**R-TIME-9** (built; TestTime_RTIME7_RTIME8_RTIME9_Option42; Q-TIME-1 amendment 2) dmzd shall never cause a misconfiguration by default: for a zone with `ntp.enabled: false` and no
`dhcp.ntp_servers` no option 42 is rendered, so no client is pointed at a server the firewall does not run.

**R-TIME-10** (built; TestTime_RTIME1_Keys; Q-TIME-1 amendment 2) dmzd shall not police the admin's own arrangements: serving switched off for a zone, a DNAT of port 123 on that zone to another
server, and a hand-set option 42 are all accepted, with no refusal and no warning. Validation checks the shape of each key and nothing about how they relate to a port forward or to each other.

## 3. High availability

**R-TIME-11** (built; TestTime_RTIME11_SharedWanBothRoles, TestTime_RTIME11_RoleScriptSwitchesSources; rig TM3, planned; the owner's note of 2026-11-13) In a **shared-WAN** pair (`ha.wan.shared`) the
passive node has no WAN of its own, so it shall take the active node as its time source, and the active node shall use the configured list; the roles swap with a failover. The render
is the same on both nodes (the role is runtime state, [../contracts/ha-state.md](../contracts/ha-state.md)):
- `/etc/chrony.conf` has no source lines but `sourcedir /run/dmz/chrony-sources.d`; chrony reads `*.sources` files from it.
- `/etc/dmz/time/active.sources` holds the configured list; `/etc/dmz/time/follower.sources` holds one line, `server <ha.vip.lan> iburst prefer`: the LAN VIP is always the active node, from
  either side, and reaches it as a host of the LAN (the same road as R-SW-35's standby default route).
- `/usr/lib/dmz/time/role.sh [MASTER|BACKUP|FAULT|STOP] [pivot]` copies the file of the node's role to `dmz.sources` in that directory (atomically, a temporary name chrony ignores, then
  rename) and runs `chronyc reload sources`. `MASTER` is the active role; `BACKUP`, `FAULT`, `STOP` and an unknown or absent state are the follower. Without an argument it reads
  `/run/dmz/ha.state`.
- **How the switch happens.** One source set is in force at a time and the switch is a `chronyc reload sources`, not a chronyd restart and not two sets with `offline`/`online`:
  `wan.sh` (the pivot, R-SW-5; schema 2 only) calls `role.sh MASTER pivot` on the way up and `role.sh $STATE pivot` on the way down, in the background, so the pivot's timing is unchanged.
  On `MASTER pivot` the script then waits 20 s for the WAN address and asks chrony for a burst (`chronyc burst 4/4`) so the node does not wait out chrony's back-off. At boot and at every chronyd
  start the drop-in `chronyd.service.d/dmz-time.conf` runs `role.sh` (`ExecStartPre`), so the directory is never empty and chronyd never starts without a role.
- The former active node becomes the follower by the same path (its `BACKUP` pivot), and the new active node, which was following it, switches to the configured list. Between the two
  switches each node may briefly follow a node that has no source; `local stratum 10 orphan` keeps the LAN on one clock meanwhile (R-TIME-4), and chrony's loop check refuses a source that
  is synchronised to this node.
- A **static-VIP pair** has a WAN on both nodes: the list applies on both, nothing follows, no role script exists. The standby's own default route is R-SW-35 (schema 2 shared WAN only).

**R-TIME-12** (built; TestTime_RTIME12_PeerMayFollowWhenZoneNotServed) The standby must be able to follow even when the admin switched serving off for the LAN zone: in a shared-WAN pair, when the
first LAN zone is not served, the input chain accepts `iifname "<lan>" ip saddr <ha.peer_lan> udp dport 123` (comment `HA peer: ntp follower`) and chrony gets `allow <ha.peer_lan>/32`. When
the zone is served the zone rule already covers the peer and neither is added.

## 4. Doctor, apply, the rig

**R-TIME-13** (built; TestDiagnose_RTIME13_ClockSynchronised, TestTimeFindings_RTIME13_NoSourceAnswers; AL-TIME-1) `dmzctl doctor` shall check the host's clock in a schema 2 document with `chronyc -c tracking` and `chronyc -c sources`:
check `time.sync` is ok when chrony is synchronised to a real source (the text gives the source, the stratum, the offset and how many sources answered); a **defect** with `AL-TIME-1` when
chrony says `Not synchronised` (stratum 0) or serves only its own clock (reference id `7F7F0101`, the orphan fallback: the LAN is consistent but the time may be wrong); a warning when the
offset is above 0.5 s; a warning (check `time.sync`, no alert) when chrony is still synchronised but none of its sources answers (it holds its last synchronisation for minutes after they go: TestTimeFindings_RTIME13_NoSourceAnswers); a warning (check `time.chrony`, no alert) when `chronyc` cannot reach chronyd. A schema 1 document is not checked. The alert engine does not raise AL-TIME-1 yet
(it needs a collector; doctor only).

**R-TIME-14** (built; TestTime_RTIME14_ChronyHandler; apply.md R-APPLY-5, R-APPLY-29) The plan component `time` and the handler `restart chrony` (`systemctl restart chronyd.service`, impact: control plane)
shall exist: the component converges after `dns` and before `bird` ([apply.md](apply.md)).

**R-TIME-15** (planned; rig blocks TM1 to TM4 in `tests/rig/TIME`, written as `tests/rig/suite_tm.py` blocks of phase N, not run) The rig's time sources are the coordinators, so rig runs never use the internet: `time.servers` of every rig
node lists `clic`, `cliw` and `sa-isp` (their chrony serves the rig's networks; they sync from nothing and use `local stratum`). Blocks: **TM1** chrony runs on each node and is synchronised
to a coordinator (`chronyc tracking` not `Not synchronised`); **TM2** a LAN client that takes DHCP reads its time server from option 42 (the zone's service address, the VIP under HA) and
`chronyc -h <vip> tracking`-style query answers; with `lan[].ntp.enabled: false` the lease has no option 42 and UDP 123 to the box times out; **TM3** shared-WAN: the standby's `chronyc sources`
shows the LAN VIP as its only source and the active node's shows the configured servers, and after a forced failover the roles are swapped within the burst time; **TM4** WAN side UDP 123 is
dropped (a probe from the WAN host sees no answer).

**R-TIME-16** (built; TestTime_RTIME16_ChronyAnswersOnTheVIP; owner, 2026-11-16: "see if chrony will work with nonlocal addresses, so that we can advertise time services on the VIP as well") The time service shall be reachable on the HA VIP of a served zone, from the VIP, on the node that holds it, including after a role change that adds the VIP while chrony runs. It is, with no extra setting: the rendered `/etc/chrony.conf` has no `bindaddress` or `bindacqaddress`, so chrony binds the wildcard and answers from the address the query was sent to. The test runs real chronyd in an unprivileged network namespace on the rendered `allow` lines and queries a VIP that arrives after chrony started. Also found by experiment (not rendered, not tested): `bindaddress <VIP>` works too, with `net.ipv4.ip_nonlocal_bind = 1` or without. DHCP option 42 already carries the zone's service address, which is the VIP under HA (R-TIME-7), and the standby does not answer the VIP because it does not hold it (R-TIME-11, R-TIME-12).

## 5. Gaps and open points

1. **Validator.** No chrony config check is wired (`chronyd -p -f` is the likely command, unverified: the tool was not available when this was written). When one is confirmed, add it as the
   file's `validate` and the golden validators test picks it up.
2. **Debian paths.** `/etc/chrony/chrony.conf` and `/var/lib/chrony/chrony.drift` differ on Debian and Ubuntu; the platform check names the supported systems.
3. **Alert engine.** AL-TIME-1 is a doctor finding only.
4. **Schema 1** renders no time configuration (R-TIME-1).
5. **Peer clock drift** of an HA pair: not here (another work item).
6. **The follower's chrony** must reach the VIP: if the active node's LAN input rule were blocked by the admin's own `firewall` section it would not follow; the generated rule is the only one dmzd adds.

**R-TIME-17** (built; TestTime_RTIME17_TZForEveryServiceAndLogin, TestTime_RTIME1_Keys, TestHA_RHA58_FailoverTZ, TestLocalZone_RTIME17_LinkTimezoneFileOrNone, TestSystem_RAPI28_HostnameTZAndClock; [Q-HA-55](../decision/Q-HA-55.md), [Q-TIME-2](../decision/Q-TIME-2.md)) **The system TZ.** Every node, schema 1 and 2, HA or not, gives every program the environment variable `TZ`: `time.tz` (schema 2; a POSIX rule such as `CET-1CEST,M3.5.0,M10.5.0/3`, a zone name such as `Europe/Berlin`, or `:/path`; no spaces or shell characters: `time.tz: must be a TZ value ...`; a zone name must be in the IANA database and a rule must parse by POSIX, report-130); without `time.tz`, the zone the box's clock is set to (Q-TIME-2; owner, 2026-12-15: "dmzd uses it"): the name after `zoneinfo/` in the target of the `/etc/localtime` link, else the first line of Debian's `/etc/timezone`, when Go's time package loads it; it is host state, read when the model is built for a plan or an apply (as the distribution is, R-APPLY-3), so two nodes of a pair whose clocks are set to different zones render different TZs; `UTC0` when neither names a zone (formerly the only default: owner, 2026-12-11: "we should sefault to UTC0 but allow it to be overrideen in dmzd.yml"; "set TZ in a fashion that causes all services and logins to get the variable, and we'll leave /etc/localtime alone"; every node; "/etc/environment and /etc/systemd/system.conf.d/10-tz.conf"). Rendered:
1. `/etc/systemd/system.conf.d/10-tz.conf`: `# /etc/systemd/system.conf.d/10-tz.conf`, `[Manager]`, `DefaultEnvironment=TZ=<tz>`: every service systemd starts;
2. `/etc/environment`: `TZ=<tz>`, the whole file (dmzd owns it): every login, through pam_env;
3. `/etc/profile.d/10-tz.sh`: `export TZ=<tz>`: every login shell, also one whose pam stack has no pam_env (owner: "Feel free to add a third file to profile.d");
4. keepalived's own drop-in carries it too (R-HA-7), so the failover has it at keepalived's next restart without waiting for a reboot.
A zone name (`America/Los_Angeles`) is a file glibc opens and the guard holds (R-HA-58); a POSIX rule (`UTC0`) is first looked for as a file that does not exist, a name the guard can only look up again every second. Go programs (dmzd, dmzctl, the guard) read a zone name the same way but do not parse a POSIX rule: with `CET-1CEST,M3.5.0,M10.5.0/3` they show UTC; `UTC0` is UTC either way, and a zone name is right everywhere.
Checked on Arch, Fedora and Debian by `tests/vm/tz.py` (a reboot, then systemd's DefaultEnvironment, services, ssh logins, `su -l`, `runuser -l`, `login -f`, a user's systemd; UTC0 and America/Los_Angeles; `/etc/localtime` unchanged). With only the first two files, Arch's `su -l` had no TZ (its pam stack has no pam_env): that is what the profile.d file is for.
`/etc/localtime` is neither rendered nor changed: a program with `TZ` does not read it (a failover with a hung disk read it on every `date`: tests/vm V27, R-HA-58). systemd reads its manager configuration at boot, so a changed `time.tz` reaches the services at the next reboot (owner: "Changes will mean a reboot, but hopefully that won't be an issue"); log lines and times shown by programs follow `TZ`, the journal's own timestamps are UTC internally either way.
