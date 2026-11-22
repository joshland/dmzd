# Field runbook: one standalone box under dmzd

The one path for a first field unit: a single box, no HA pair, Arch Linux. Follow it top to bottom. Other pages are background ([INSTALL.md](INSTALL.md), [FIELD-TEST.md](FIELD-TEST.md), [MAP.md](MAP.md)).
Everything here runs as root (`sudo`). Anything not on this page is experimental ([MAP.md](MAP.md)).

## 0. Before you start

- A base-installed Arch box with working networking, and its **console** (physical, or the VM console). Step 5 changes the addresses you are logged in on; ssh alone is not enough.
- Know the NICs: `ip -br link` shows each MAC. dmzd matches NICs by MAC and renames them (`wan0`, `lan0`).
- Docker, NetworkManager and netctl are in the way; step 4 lists them.

## 1. Install

Add the testing registry once, then install ([INSTALL-ARCH.md](INSTALL-ARCH.md) has the key step and the fingerprint check):

    curl -fsS https://git.ashbyte.com/api/packages/Firewallers/arch/repository.key | sudo pacman-key --add -
    sudo pacman-key --finger 22D333108EE6BE1EA7A4A4214480564A7CB251A9
    sudo pacman-key --lsign-key 22D333108EE6BE1EA7A4A4214480564A7CB251A9
    # append to /etc/pacman.conf:  [dmzd-testing]
    #   Server = https://git.ashbyte.com/api/packages/Firewallers/arch/dmzd-testing/x86_64
    sudo pacman -Sy dmzd-all

No registry: download the release files, check `SHA256SUMS`, then `sudo pacman -U ./dmzd-keyring-*.pkg.tar.zst ./dmzd-tools-*.pkg.tar.zst ./dmzd-[0-9]*.pkg.tar.zst ./dmzd-features-*.pkg.tar.zst ./dmzd-webbs-*.pkg.tar.zst ./dmzd-all-*.pkg.tar.zst` ([INSTALL.md](INSTALL.md) section 1).
Success: `dmzctl --help` prints. Failure: a pacman signature error means the key step was skipped.

## 2. Switch the journal on

    sudo dmzctl journal on

Every dmzd command and what it ran is now written to `/var/log/dmz/journal/` (no secrets). Do this first, so a failure later can be read back. `dmzctl journal status` says it is on.

## 3. Write the config

Either, interactively:

    sudo dmzctl setup

Or, from an OPNsense or pfSense backup (`--mac DEV=MAC` names the NIC on the new box, e.g. `--mac vtnet1=aa:bb:cc:dd:ee:02`; `--out DIR` says where the files go):

    sudo dmzctl migrate opnsense --in config.xml --out /root/migrated

Read the migration report, then copy `gateway.yml` to `/etc/dmz/gateway.yml`. Then:

    dmzctl validate
    dmzctl secret check

`validate` must end without errors; read its warnings. `secret check` lists every secret file the config names with its state. For a missing one, type the value at a terminal: `sudo dmzctl secret set /etc/dmz/PATH` (`--force` replaces an existing file). A standalone box usually has none.
Failure: `validate` names the key; fix `/etc/dmz/gateway.yml` and run it again.

## 4. Check the box

    sudo dmzctl host check

Read every row. A **FIX** row stops the takeover: remove the cause (a running docker daemon: `systemctl mask --now docker.service docker.socket`). A **warn** row names a service the takeover will stop (systemd-resolved, NetworkManager, another DNS or DHCP server); if you need one, plan `--keep UNIT` in step 5. Run it until no FIX row is left.

## 5. Take over (from the console)

    sudo dmzctl host takeover --rename-links

What it does: arms a **dead-man timer** (default 10 minutes, `--window MIN` 1 to 60), stops the services that compete with the config (NetworkManager, systemd-resolved, other firewall managers, plus DNS/DHCP/NTP servers the config turns on), renames the NICs to the config names (each link drops briefly, hence the console), starts systemd-networkd and applies the config.
If you do nothing, or any step fails, the box goes back to NetworkManager and its old addresses by itself. Check state, then from a **second session** (still reachable on the new address), inside the window:

    sudo dmzctl host status          # running, done, failed, rolled-back, confirmed
    sudo dmzctl host confirm         # keeps it, masks what was stopped

Wrong, and you do not want to wait: `sudo dmzctl host rollback`. If the output says `THE NETWORK WAS NOT RESTORED`, at the console run the commands it lists ([INSTALL.md](INSTALL.md), "Hand the interfaces to dmzd").
It refuses before changing anything when a needed secret file is missing, or when it would cut your own ssh session; run it from the console.

## 6. Check the result, then reboot

    dmzctl status         # links, services, HA, VPN on one screen
    sudo dmzctl doctor    # defects and warnings; fix what it names
    sudo dmzctl test      # the box does what the config says (read-only)
    dmzctl converged      # exit 0: nothing waits, the plan is empty

Then `sudo systemctl enable --now dmzd` if it is not running, `sudo reboot`, and run the four commands again. Success: all pass after the reboot, and the LAN clients get addresses and DNS.

## 7. Change the box later

    sudoedit /etc/dmz/gateway.yml
    dmzctl validate
    sudo dmzctl apply --check        # what would change; changes nothing
    sudo dmzctl apply                # applies, arms a rollback timer (default 5 minutes, `--window MIN`)
    sudo dmzctl confirm              # WITHIN THE WINDOW, from a session that still works

**An apply through the daemon rolls back by itself unless you confirm it.** If you forget `dmzctl confirm`, your change is undone at the end of the window. Check with `dmzctl converged` and `dmzctl status` afterwards. `dmzctl rollback` needs `--host`; to undo an apply by hand let the timer run out.
If the apply fails, read what it printed, fix the file, and run `apply --check` again.

## 8. When something fails

    sudo dmzctl journal show --since 2h
    sudo dmzctl diag --anonymize --out /root/diag.tar.gz

Save both, with `dmzctl host status` and the files in [FIELD-TEST.md](FIELD-TEST.md) section 2 (the full capture list). Write the report as `bug_reports/report-NN.md` ([../bug_reports/README.md](../bug_reports/README.md)). Never put a secret, token or login code in it.
Going back to the old setup: `sudo dmzctl restore --last-good` (a validated restore point, applied under the rollback window: confirm it with `dmzctl confirm`).
