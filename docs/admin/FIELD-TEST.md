# Field test guide: what to run, and what to capture when something goes wrong

For a box you are bringing under dmzd by hand. The steps are [INSTALL.md](../install/INSTALL.md) and [ADMIN-SETUP.md](../install/ADMIN-SETUP.md); this page says what to look at on the way and what to **save** when a step
does not do what it should, so a failure becomes a report that can be fixed (bug reports: [../bug_reports/README.md](../../bug_reports/README.md)).

Run everything as root on the box. Nothing here changes the box unless it says so.

## 1. Before anything changes

Switch the operations journal on first, so that every command dmzd runs from here on is recorded (R-LOG-12):

```
dmzctl journal on                      # off by default; one JSON line per dmzd run and per command it executes, no secrets
dmzctl journal show --since 2h         # what happened; save the output (or /var/log/dmz/journal/) with any report
```

```
dmzctl host check                      # what stands in the way; FIX rows stop the takeover, warn rows say what the takeover will stop
dmzctl host check --tf-ready           # only for a box that will be Terraform-managed
dmzctl validate                        # the config alone; read the zone matrix and the warnings
dmzctl apply --check                   # what an apply would change (needs the box taken over already)
```

Save the output of `dmzctl host check`: it names every service the takeover will suppress (`dmzctl help bootstrap` lists the rules) and every listener on port 53.
If you need a service the takeover would stop, say so before: `dmzctl host takeover --keep UNIT` exempts one unit (a kept unit that still holds a needed port refuses the takeover, with the reason).

## 2. The takeover

```
dmzctl backup create --reason before-takeover      # a restore point of your own (one is also taken automatically)
dmzctl host takeover                               # from the CONSOLE if it changes the address you are logged in on
dmzctl host status                                 # while it runs and afterwards: running, done, failed, rolled-back, confirmed
dmzctl host confirm                                # from a session that still works, within the window (default 10 minutes)
dmzctl host rollback                               # now, if it is wrong: you do not have to wait for the timer
```

Before it changes anything the takeover refuses (and says why) when a secret file the apply needs is missing (`/etc/dmz/ha/sync.key`, `/etc/dmz/ha/vrrp.secret` of an HA pair: `dmzctl bootstrap` makes them) and, over ssh, when the new config would drop your own session (your session arrives on the WAN and `wan_to_local` has no `ssh`, or on an interface no zone names). This is the field incident of 2026-11-21: a missing `ha/sync.key` failed the apply after NetworkManager was already off. Run from the console to skip the lock-out check. If a rollback prints `THE NETWORK WAS NOT RESTORED`, the box did not get its old addresses or default route back: at the console run `sh /usr/lib/dmz/takeover-rollback.sh` and `sh /usr/lib/dmz/takeover-live-restore.sh`, or the `ip addr add` / `ip route replace` lines it printed, and save `/var/lib/dmz/takeover-snapshot.json` with the logs below.

On a stock Arch box systemd-resolved is socket-activated, so the takeover must stop its sockets too, or a request wakes the service and its stub is back on port 53 (this is what the rig checks, rig 1b T2.*; the product behaviour is described by R-CLI-68).

The takeover also records the firewall and the ssh units in `/var/lib/dmz/takeover-before/` (save it with the logs); a rollback puts `nftables.service`, `/etc/nftables.conf`, the drop-ins and the live ruleset back and checks that sshd is active and port 22 listens. A session on the WAN needs `firewall.hold_ssh: all` as well as `ssh` in `wan_to_local` (the hold ruleset otherwise cuts it); `host takeover` refuses at F1 without it, and `host adopt` writes both when your session arrives on the WAN.

What the takeover does to the box: it arms the dead-man timer, stops and disables the competing services (one line each), starts systemd-networkd, applies the configuration, checks that `dnsdist` serves port 53 when DNS
is on, and waits for you. `host confirm` keeps it, masks the services it stopped, and schedules the removal of the installer and probe logins. A rollback restores the network manager, the addresses and routes
the box had, and the services it stopped (not a process it had to kill).

**Save, if the takeover fails or you roll it back:**

| What | Command |
|---|---|
| the state of the last takeover | `dmzctl host status` and `cat /var/lib/dmz/takeover-status.json` |
| the log of the run | `ls /var/log/dmz/` then the newest `takeover-*.log` |
| what it stopped | `cat /var/lib/dmz/takeover-suppressed.json` (a rollback or a confirm may remove it: copy it while the run is still waiting) |
| the rollback script that ran | `cat /usr/lib/dmz/takeover-rollback.sh` |
| the units' journal | `journalctl -b -u dmz-takeover-run -u dmz-takeover-rollback -u systemd-networkd -u dnsdist -u kea-dhcp4 --no-pager` |
| who holds port 53 now | `ss -H -lunpt 'sport = :53'` and `systemctl status systemd-resolved dnsdist --no-pager` |
| the network as it is | `ip -br addr; ip route; networkctl status --no-pager` |
| your config | `/etc/dmz/node.yml` (this node) and `/etc/dmz/dmzd.yml` (the rest; they hold no secret; paths only) |
| the operations journal | `dmzctl journal show --since 2h` (or copy `/var/log/dmz/journal/`) |

Then one archive of the box: `dmzctl diag --anonymize --out /root/diag.tar.gz` (hardware, counters, sysctl, dmzd state; `--anonymize` strips addresses, MACs and host names; `--keep-map FILE` keeps what was replaced,
mode 0600, for you only).

## 3. After the takeover

```
dmzctl doctor                          # defects and warnings (installer login still there, an emergency listener open, a changed dmzd.yml, a Terraform release, systemd-resolved still running)
dmzctl converged                       # exit 0 when nothing waits and the plan is empty (HA: the pair is up)
dmzctl status                          # links, services, HA, VPN in one screen
dmzctl test                            # the box does what the config says (read-only)
dmzctl backup list                     # restore points; `dmzctl restore --last-good` goes back
dmzctl motd                            # the login message, as you will see it on the console
```

On a terminal the doctor colours its `ok`, `warn` and `DEFECT` labels (R-DOC-11); `NO_COLOR=1` or `--color never` turns that off, `--color always` keeps it through `less -R`.

An HA pair: `dmzctl ha status` on both nodes (`failover ready` or `NOT ready` with the reasons), `dmzctl doctor` on both, and the conversion procedure is [HA-CONVERT.md](../install/HA-CONVERT.md).

## 4. If a hand edit of dmzd.yml does not take effect

This one is not understood yet (it is open until a second fact arrives), so capture the facts **before and after** the edit, on the box, in one go. Do not fix anything in between:

```
ls -l --time=full-iso /etc/dmz/dmzd.yml ; sha256sum /etc/dmz/dmzd.yml
cat /var/lib/dmz/applied.json 2>/dev/null          # when and with which hash the last confirmed apply was made
cat /var/lib/dmz/managed 2>/dev/null               # present: the box is Terraform-managed and refuses hand edits
dmzctl validate ; dmzctl apply --check             # what dmzd thinks the change is
dmzctl doctor | grep -i "config\|applied\|managed"
systemctl is-active dmzd ; journalctl -u dmzd -n 80 --no-pager
dmzctl fw show | head -60                          # the loaded rules, to compare with what you edited
```

Then run `dmzctl apply` (not `--check`) and save its whole output and what it said at the end (`confirm` needed? rolled back?), then the same list again. Say **what you edited** (the key and the old and new
value) and **what you expected to change** (a rule, an address, a service). With a restore point from `dmzctl backup list` the two versions of the file can be compared offline.

## 5. If webbs or the installer misbehaves

| What | Where |
|---|---|
| webbs activity and state | `dmzd-webbs log -n 100`, `dmzd-webbs status` (the operating user's `~/.dmzd/`) |
| webbs mode on a node | `dmzctl webbs status`, `journalctl -u dmz-webbs --no-pager` |
| the installer and probe logins | `dmzctl installer status`, `dmzctl probe status`; `dmzctl doctor` raises both while they exist |
| the API's audit | `/var/log/dmz/api-audit.log` |

## 6. Giving it back

Paste the saved files into the conversation, or write `bug_reports/report-NN.md` (next free number; Status, Found, Area, Requirements, Severity, What happens, Expected, Reproduction). Never put a secret, a token or a
pairing or login code in a report: the files above hold paths, not secrets, and `--anonymize` covers the archive.
