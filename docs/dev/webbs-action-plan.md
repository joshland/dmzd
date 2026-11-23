# dmzd-webbs: action plan (high-level spec and flow)

Status: a draft for the owner to change (2026-11-20). It says what webbs is for, the one flow it enforces, who does what, what can fail and what happens then.
It is not the contract: [docs/spec/webbs.md](../spec/webbs.md) is (R-WEB-1 to R-WEB-45 today). When this plan is agreed, the changes go into the spec as new
requirements (from R-WEB-46) and decision records, test first.

## 1. Purpose

`dmzd-webbs` takes an admin of a pfSense or OPNsense firewall ("*Sense") from an export file to one or two running dmzd nodes, in one predictable session, on a
base-installed Arch box that has no configuration yet. It runs without privilege on the box (a regular user), is reached from a browser (default 127.0.0.1 with an
ssh forward) and from a terminal client that also works on a virtual console. It writes a `gateway.yml`; the install and the takeover are separate, asked-for steps.

Out of scope: running the firewall (that is `dmzd`), long-term configuration changes (`dmzctl`, the API, Terraform), anything that needs a secret passing through
a web form (R-WEB-16, Q-WEB-4: secrets are set with `dmzctl secret set`).

## 2. Principles

1. **Device first.** What the box is (standalone, static-VIP pair, shared-WAN pair), its interfaces, addresses and names are decided before anything is imported
   (Q-WEB-6). The import is a migrator of the *Sense rules into a device that already exists, never the author of the device.
2. **One fixed order, enforced.** Four steps (section 3), each reachable only after the one before is complete, in the page and in the console client alike. The
   admin always sees where they are, what is done and what happens next.
3. **Nothing happens by surprise.** Every step that changes the machine is asked first, says what it does to a network connection, and has a way back (the
   dead-man timer of the takeover, the backup of a replaced file).
4. **No secrets in the browser.** webbs never shows, takes or stores a password, key or token; it names the exact command that sets each one.
5. **Resumable.** The state file and the activity log (R-WEB-41, R-WEB-42) say the last completed step; a restart, a lost session or a failed takeover resumes at the
   right place with one line that says what to do.
6. **Failures are known and named.** Each point where a session can stop has a stated outcome (section 6), and a regression test that says what is required and
   what is ignored (R-CLI-52).

## 3. The flow

```
 1 Device  ->  2 Import  ->  3 Walk the import  ->  4 Overall review  ->  Install  ->  Takeover  ->  Confirm
                                                          \-> (branch) Terraform plan
```

Configuring a new device or device pair must happen in stages, even if we're importing.

Regular people will not like the extreme difficulty of the current arrangement.  We can expect a new device, with uncertain webconfiguration. Someone has to install the machine, someone has to install dmzd.  That someone should also have the steps needed to run the setup.  The setup should work the same in cli or GUI.  The GUI will be web services. 

Once we install dmzd, we should be able to setup web-bootstrapping mode.  We should have a login that can be expired later "installer"and it's default password should be 'dmzd'.  This will allow someone to configure interfaces, vlans, and other details through a python cli without supplying any root passwords.

It should also be allowed to trigger webbs mode.  In webbs mode, the MOTD prompt should include the webbs code and the webbs pairing code.  These should be kept separate because they serve difference purposes.  The webbs setup should offer the web-UI, and we web-ui must be able to trigger the pairing, and accept a pairing password, and have a status that shows that we're paired with another use.

When pairing, we should write to all consoles (wall or simiar) that pairing mode is enabled. Since this only happens with webbs, it will not interfeere.  Other platform require the web, I want to allow text-only admins to handle this from the cli if possible.

Webbs should be able to run on the dmzd nodes, or on the admin workstation.  On the workstation, it creates a local socket and allows a full configuration workflow and validation to operate.  There would need to be some button we could click to connect to a dmdzd node which is unconfigured via ssh, and pull cpu, mem, storage, and nic device characteristics. 

Our goal in handling the migration is to take it in pieces, there are two categories - thigns that work on dmzd and things that don't work on dmzd. From local, we need to connect to the unit(s) and prepare configuration, from remote, we need to have a plan for basic device cojnfgiuration (installer), and then optionally engage webbs mode.  Note: doctor should report on the installer user, and we should alert on that as wlel, if it is enavled this is a serious security bug.

Admin starts device config -> we must have the details, either connecting remotely or local + ssh
if we're connecting via SSH, the admin may need to start a companion process to assist with webbs 
Once we ahve the device data, we should allow the admin to set interface characteristics and details
- vlans, bonds, etc
- ip addresses, dhcp ranges, hostname

We should also allow them to leap immediately into *Sense migration.  We need a feature review [rejected/accepted]
We need to ensure that we have proper configuration with locally or remotely generated gateway.yml.
The webbs users will need to be able to set gateway.yml and store it locally or else transmit it to the devices
webbs users will need to be abel to set secrets.
When we're preparing to apply the configuration, we should allow a "validation" opertaion, where webbs will attempt to trigger a ping to the intended addresses from the device itself.  If the admin tells them to put 10.1.1.1 on the new dmzd device, this should produce an error, whci the admin can forcibly override.

If the admin changes gateway.yml on a dmzd node, during or after webbs we need to know how to apply the changes. I tested a variety of things and I was unable to coerce changes from gateway.yml into action on the dmzd nodes.  

Here is the old spec which describes our current use.

**Step 1: Device.** The device style; the WAN, LAN and, for a pair, the HA link (a dedicated NIC, or a VLAN on the LAN NIC when the box has two NICs: Q-WEB-5);
the NIC for each role chosen from this machine's real interfaces (R-WEB-30); addresses, shared (VIP) addresses per LAN zone, hostnames and node names; the pair
is found and paired here (R-WEB-21 to R-WEB-29, Q-WEB-1). Out: a validated device description. Nothing is written to `/etc` yet.

- the administrator should define interfaces here prior to import for lan and wan, for HA they must define the VLAN or interface for HA.
- the admin should set hostnames prior to import.
- the admin may set interfaces addresses here prior to import
- if dmzd-webbs is run as sudo, the interfaces should offer 

**Step 2: Import.** The admin loads the *Sense `config.xml` in the browser (it never leaves the machine: the converter runs as WebAssembly, R-WEB-16). The
converter maps the *Sense configuration **onto the device of step 1**: it never overwrites step 1's choices without an explicit choice. The device names of
the old box are mapped to role names (`lan0`, not `vtnet1`: Q-MIG-4, R-MIG-13) unless the admin names a NIC. Out: the converted configuration and the migration
report (mapped, to review, not migrated).

<Down>

**Step 3: Walk the import.** The structured editors (R-WEB-36), one area at a time in a fixed order: interfaces and zones, DHCP (the range must not contain addresses
that are static elsewhere, such as BGP neighbours and route next hops), DNS, firewall rules and port forwards, routes, routing (BGP) and VPN, then everything the
migrator could not map. Each area shows the *Sense value, the proposed dmzd value and the reason; the admin accepts, changes or marks it for later. Out: every
area visited, every *to review* line answered or deferred.

**Step 4: Overall review.** The whole file for each node (R-WEB-32, R-WEB-44 shows the diff against the conversion): validator result per node, the zone matrix, the
list of open secrets (`dmzctl secret set PATH` for each, R-WEB-37), the list of what the migrator did not carry over. Here the admin chooses the ending:
- **Save and install**: `sudo dmzd-webbs install FILE` places `/etc/dmz/gateway.yml` (validated, the old file kept), then the console offers the takeover
  (R-WEB-33). Installing deploys nothing; the output says what to run next (first time: `dmzctl bootstrap` or `dmzctl host takeover --rename-links`; later:
  `dmzctl validate`, `dmzctl apply --check`, `dmzctl apply`).
- **Terraform plan** (Q-WEB-7, NEXT-RELEASE section 11): a directory with one `dmz_config` per node, `dmz_secret` resources for the open secrets and a README; webbs
  only writes files, it never runs Terraform.

**Install and takeover** (outside the browser, with sudo, from the console): preflight (the checks of `dmzctl host check`: Arch, kernel modules present for the
running kernel, nf_tables answering, no NetworkManager or netctl in the way, tools installed), validate, secrets, then the takeover under a dead-man timer; the
NICs are renamed to the configured names when asked (`--rename-links`, from the console, never over ssh on a link it touches); for a pair, the token the other node
joins with. The admin opens a second session, checks the box answers, and runs `dmzctl host confirm`; without it the box returns to its previous state when the window
ends.

## 4. Who does what

| Part | Does | Never |
|---|---|---|
| Browser page (steps 1 to 4) | the forms, the import (WebAssembly), the editors, the review; talks to its own server only (R-WEB-3) | take a secret; run a script; reach the peer except through webbs |
| Console client | the same four steps as text, a visible prompt, `status`, pairing, the install and takeover questions; announces what the web page does (NEXT-RELEASE 13) | accept input on the node that does not drive after pairing, until the configuration is executed |
| `dmzd-webbs` server | state, the conversion hand-over, validation (the CLI's own rules), the peer draft exchange (R-WEB-23), the activity log | run as root; write to `/etc` itself (only `install` does, under sudo) |
| `dmzctl` | preflight, install of secrets, bootstrap, takeover, confirm, apply | be called with a secret on a command line |
| `dmzd` | runs the configuration once applied | |

## 5. State and visibility

- The state file (`~/.dmzd/webbs.state`) records the last completed step and its path; the log (`~/.dmzd/webbs.log`) is the one-line-per-event record (no secrets).
  Both are of the operating user, never `/root`.
- `status` (console) and the step bar (page) show: the step, this node and its role, the peer and whether it is paired and which side drives, the draft and whether it
  is saved, what is installed, what is waiting for `host confirm`, what happens next.
- After a lost session or a failed takeover the next start prints `last time: ...` and the one thing to do.

## 6. Failure points and what happens (from R-CLI-52 and the field tests)

| Where | What fails | Outcome |
|---|---|---|
| Preflight | not Arch, tool missing, running kernel has no modules, nf_tables does not answer, netctl or NetworkManager in the way | refused before anything changes; the list is printed |
| Takeover, before the timer | gateway.yml unreadable (not root) or invalid | refused, nothing changed, the hint says sudo or the validator's line |
| Takeover, after the timer | disabling the old manager, starting networkd, applying the configuration | the step is named, the rollback runs at once, the timer is cancelled, and the output says whether the rollback worked and the manual command |
| Apply | NICs not named as configured | rolled back; the output names `--rename-links` (console) or a reboot |
| Confirm | networkd not running | refused, the timer stays and will roll back |
| Rollback | **open (report-39):** a stopped networkd leaves the addresses it set; a box without a network manager keeps the migrated addresses until reboot | to decide: save the live addresses before the takeover and put them back |
| A pair | HA link missing or two-NIC pair | step 1 will not complete without a link (dedicated or VLAN); HA is never silently dropped |
| Install | file invalid, or exists without `--replace` | refused with the reason; replaced files are copied to `/var/lib/dmz/backup` |
| Console | pairing dialog never ends, input swallowed by a child | R-WEB-39, R-WEB-40: the dialog ends by itself, one reader of the terminal |

## 7. What is built and what is not (2026-11-20, 1.40.64)

Built: the network-plan form (steps of R-WEB-4 to R-WEB-13), pairing (R-WEB-21 to R-WEB-29), the import in the browser (R-WEB-16, R-WEB-30, R-WEB-35 to R-WEB-38), the
editor and its structured sections (R-WEB-32, R-WEB-36), the install and the takeover offer (R-WEB-33), the activity log and state (R-WEB-41, R-WEB-42), role names
and the name field (R-MIG-13), the HA answers in the import page and CLI (R-MIG-14), the takeover's failure path (R-CLI-52).

Not built: the enforced four-step flow (Q-WEB-6 is decided, option B, no spec yet); the console prompt, `status` and the visible hand-over (NEXT-RELEASE 13); the
Terraform ending (NEXT-RELEASE 11); the VLAN HA link in the device form (only the import has it); the rollback restoring live addresses (report-39); a headless
proof of the page and console on real nodes (rig-1b slices 2 and 3).

## 8. How it is proven

- Unit tests with scripted terminals and fake runners for every rule above (named tests, R-ids in the names).
- The browser flow end to end in a headless run (`internal/webbs/e2e`), including the wasm converter.
- Rig 1b (hosta-2, hostb-2): install from the registry, migrate with the nodes' real MACs (slice 1, passing), the takeover under the dead-man timer, pairing and
  convergence, then the console and HTTP flow headless. The owner's own two boxes (dmzd-0, dmzd-1) remain the final proof of every field-facing change.

## 9. Questions to settle when this becomes the spec

1. Is the step order exactly four, and may the admin go back? What does going back from step 3 to step 1 do to an import already made?
2. Does a standalone box skip any step (the pair parts), or only hide them?
3. The takeover over ssh: refuse, detach, or only warn (Q-WEB-3)?
4. Terraform ending: what the bootstrap document holds, how the API listener is reached from another machine (Q-API-1, Q-WEB-7)?
5. What `status` must always show, and whether the console and the page may drive at the same time.
6. The rollback: restore the previous live addresses, or leave the migrated ones and say so (report-39)?
7. Where the DHCP range, route next hops and BGP neighbours are checked against each other (the 10.76.2.11 case): a warning in step 3, or a refusal?
8. Raw `gateway.yml` entry (Q-WEB-6 option C): not built unless asked: still wanted for experts?
