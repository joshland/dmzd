# Contract: adding the second node over ssh (`dmzctl ha add`)

**Status:** built, gap (2026-11-26): built with unit tests (R-CLI-76 to R-CLI-80) and proven on the local bed (V15 end to end, V16 the revert); a
rig 1b run from a pristine snapshot (the package install) and the dead-man after a killed run are open. Decision: [Q-HA-32](../decision/Q-HA-32.md).

## 1. Parties and direction

| Party | Role |
|---|---|
| the **admin** | runs `sudo dmzctl ha add LOGIN@HOST` on the standalone box, confirms the second box's host key, gives the sudo password if one is needed, answers the install and the final question |
| the **primary** (the standalone box, root) | drives everything: reads, sends the probe frames, converts, applies its own document, sends the secondary its document and secrets, pairs, finishes |
| the **secondary** (a fresh Arch box) | answers over ssh as `LOGIN` (sudo for changes): its facts, the probe listener, the receive, its takeover, its confirm |

Direction: always primary → secondary. The secondary never connects to the primary; no listener is opened on either box.

## 2. Transport and authority

- **ssh as the admin.** dmzctl runs ssh as `$SUDO_USER` (`runuser`), so the admin's key, agent (`sudo --preserve-env=SSH_AUTH_SOCK`) or password
  authenticates; a private directory under `/run` (owned by the admin) holds the pinned `known_hosts` and the control sockets. One master connection
  per address (`ControlMaster`, `ControlPersist`), every command multiplexed over it.
- **Host key.** The ed25519 key from `ssh-keyscan`, shown as its SHA256 fingerprint and confirmed by the admin (y/N), then pinned
  (`StrictHostKeyChecking=yes`, `HostKeyAlgorithms=ssh-ed25519`) for the box's first address and its HA address.
- **sudo.** Root login: none. `sudo -n true` succeeds: `sudo -n`. Otherwise the password is read once without echo, kept in memory, fed as the first
  line of stdin to `sudo -S -p ''` for each command, and zeroed at the end.
- **Two sessions.** The first, to the address the admin gave, runs steps 2 to 6. The second, to the secondary's HA address over the HA cable, runs
  everything after the final question: the HA addresses are the same before and after both nodes rename their NICs, so the session survives the
  applies (ServerAlive 5 s × 6).

## 3. Messages

**Facts** (step 2, no sudo): the sectioned output of a fixed shell script, `##<name>` lines followed by the value: `hostname`, `arch` (`uname -m`),
`kernel`, `pacman` (path), `link` (`ip -j link`), `addr` (`ip -j addr`), `time` (epoch seconds), `ntp` (`yes`), `df` (`df -Pk /`), `gateway`
(`present`), `dmzd` (`pacman -Q dmzd`), `uid`, `sudo` (`nopasswd`), `end`. An answer without `end` is refused as cut short.

**Install** (step 3, sudo): `pacman-key --add -` (the registry key on stdin) and `--lsign-key`; the primary's `[dmzd...]` sections appended to
`/etc/pacman.conf` unless one is there; `pacman -Syu --noconfirm`; each cached package file on the stdin of `cat > /var/cache/dmz-ha-add/<file>`, then
`pacman -U --noconfirm --needed` and the directory removed (or `pacman -S --needed <names>`); `pacman -Q dmzd` shall equal the primary's version.

**Probe** (step 4): the secondary runs `dmzctl ha add --listen 8 --nonce <16 hex>` (sudo) and prints one JSON line
`{"heard":{"<nic>":["lan"|"wan"|"ha",...]},"up":["<nic>",...]}`; `up` are the NICs it brought up and put back down. The primary sends, from 1.5 s after
the start, every 200 ms, out of each of its three NICs: a broadcast Ethernet frame, source the NIC's MAC, EtherType 0x88B5, payload
`dmzd-ha-add/1 <nonce> <role>` padded to 60 bytes. The listener counts only frames with the run's nonce, untagged or with one 802.1Q tag, not its own.

**Temporary HA addresses** (step 6): `ip addr replace <primary HA address> dev <HA NIC>` here, `ip link set dev <nic> up && ip addr replace <secondary HA
address> dev <nic>` there (sudo); removed again if the run stops before the final question.

**Receive** (step 9, sudo): `dmzctl ha add --receive` with one JSON object on stdin (at most 4 MiB):
`{"doc":"<the secondary's gateway.yml>","bundle":<bootstrap bundle v1>,"hashes":{"secret":"<sha256>","sync":"...","tunnel/<n>/private":"...",...},"from":"<primary HA address>","journal":true}`
(`journal` is left out with `--no-journal`, Q-HA-36). The bundle is `bootstrap --join`'s (`{"v":1,"vrid","vip","peer","secret":<base64>,"sync":<base64>,"tunnels":[{"name","private","public"}],"files":[{"path","data":<base64>}]}`;
`files` are the common secret files of R-SEC-47 the secondary's document names, one per path, hashed as `"file/<path>"`; an older secondary ignores
them, and a file the primary lacks is left out and named by the secondary as not carried; `ca_cert` and `ca_key` are the pair CA's certificate and
key, base64 of the PEM, hashed as `"ca/cert"` and `"ca/key"`, present when the primary has the CA (R-API-18: made by its HA secrets step) and
written into `/etc/dmz/ha` (key 0600, certificate 0644); an older secondary ignores them and `ha peer setup` carries the CA later). The
secondary writes the document (0640), then the secrets with `bootstrap`'s modes (0600, tunnel public keys 0644; a common secret file in its kind's directory, made 0700), refusing any that already differ;
each written file's sha256 (trimmed content plus newline) shall equal `hashes`; then `/var/lib/dmz/bootstrap/joined.json` as `--join` writes it
(`fp: "ha-add"`). Before its takeover starts keepalived, the secondary writes `1` to `/run/dmz/ha.maint` (held: on a shared WAN that track file has
weight 0, so keepalived stays in FAULT and takes no shared address, Q-HA-37), and with `journal` it switches its command journal on (R-LOG-12).

**Takeover, status, pairing, confirm**: the existing commands over the HA session: `dmzctl host takeover --rename-links --window <w>`,
`dmzctl host status` (the `state` line), `systemctl stop dmz-ha-guard; dmzctl ha pair --yes --timeout 90; systemctl start dmz-ha-guard` on both nodes
at once (the `code` lines compared by the primary), `dmzctl apply -e dmz_rename_links=true` (the second apply, after the pins), `cat /run/dmz/ha.state;
dmzctl ha status` (held before the confirm: not MASTER, `maintenance  ON`, the peer reachable; BACKUP after the release), `dmzctl host confirm`, then
`dmzctl ha maintenance off` (the release). On a failure after the takeover started: `echo 1 > /run/dmz/ha.maint`, then each of `dmz-ha-guard`, `keepalived`,
`conntrackd` and `dhcpcd-wan` stopped on its own (a unit that does not exist is not an error), then `dmzctl host rollback`.

## 4. Semantics

- **Nothing changes on the primary before the final question.** Before it the secondary has, at most: dmzd installed with its repository and key, its
  NICs left as found, two temporary addresses that are removed if the run stops.
- **Bring-up order** (R-CLI-80): primary first (secrets, restore point, the dead-man `dmz-ha-add-revert`, the apply with renamed NICs, active within
  90 s), then the secondary (receive, takeover with its window), then the pairing, a second apply on both (the overlay needs the pins), this node MASTER and
the second box held (in maintenance, never MASTER) each reaching the other, then the **fixed finish order**: the
  primary's dead-man is cancelled, then the secondary confirms, then it is released (`ha maintenance off`) and shall become BACKUP (Q-HA-37).
- **The API link last** (R-OVL-5): after the release, the core of `dmzctl ha peer setup` (R-CLI-84 to R-CLI-86) runs over the same session: it waits
  up to 3 minutes for both daemons to converge, writes the admin overlay and `admin.peer` into both documents (the standby first, each under its
  daemon's rollback window, confirmed only after the overlay and both API calls work) and makes one `peer` token on each node for the other. Its
  requests to the secondary are `dmzctl ha peer setup --respond` (one JSON request on stdin, one answer on stdout); the values are sealed to the pinned
  peer. The final question names this step.
- **No takeover until confirmed** (Q-HA-37): the secondary is held in maintenance from `--receive` to its release, so a failed run or a lost session
  never leaves a second holder of the LAN address or the WAN.
- **The journal** (Q-HA-36): unless `--no-journal`, the primary switches its command journal on at the start of the bring-up, the secondary at
  `--receive`; both stay on.
- **The pairing trust**: both nodes run `ha pair`; the primary reads both codes, one from itself, one over the session whose host key the admin
  confirmed. Equal codes are what the admin's comparison of two consoles proves; unequal ones stop the run.
- **What is left behind** on success: the pair on both nodes; on the secondary dmzd, its repository and key, and nothing of the admin's (no key, no
  password stored); on the primary `/var/lib/dmz/ha-add/` (the standalone document, the state) and the log.

## 5. Failure behaviour

| When | What happens |
|---|---|
| a check fails, a question is declined, ssh or sudo fails before the final question | the run stops; temporary addresses removed; nothing on the primary changed |
| the primary's apply fails, or it is not active within 90 s | `--revert` at once: the standalone document applied with the NICs renamed back; the secondary was not touched |
| receive fails | `--revert` at once on the primary; nothing runs on the secondary |
| the takeover, pairing, the second apply or the HA states fail | the secondary first: held, its HA services stopped, `dmzctl host rollback` over the session; then `--revert` on the primary. If the session is gone, a block in capitals says the secondary may hold addresses until its window ends and to run `dmzctl host rollback` at its console or power it off (Q-HA-37) |
| the run dies (session lost, kill) after the final question | the primary's dead-man runs `--revert` after window + 10 minutes; the secondary, held in maintenance, takes nothing and its takeover window rolls it back |
| the run dies between the cancel of the dead-man and the secondary's confirm | the primary stays the lone primary of a pair (active); the secondary, held, rolls back; run `ha add` again |
| the release fails after the confirm | the pair stays (the primary active); the secondary stays held and the run says to run `dmzctl ha maintenance off` on it |
| the API link fails | each node's change is rolled back by the link (or by its window); the pair stays as it is; the run says to run `dmzctl ha peer setup` and returns 1 |
| `--revert` itself fails | it says so with the manual command; the dead-man timer, if still armed, tries once more |

## 6. Versioning

The probe payload carries `dmzd-ha-add/1`. The receive JSON and the facts sections are read only by the same dmzd version (R-CLI-77 installs the
primary's version on the secondary first), so they change together with the code; the bundle is `bootstrap`'s v1.

## 7. Tests

`internal/ctl/haadd/add_test.go`: the probe frame (TestProbe_RCLI78_FrameRoundTrip), the match (TestMatch_RCLI78_OneNICPerRole), the facts and
checks (TestFacts_RCLI76_ReadAndPreChecks), the target (TestTarget_RCLI76_LoginAndHost), the repository copy (TestRepo_RCLI77_SectionsCopied), the
receive (TestReceive_RCLI79_DocAndSecretsIdentical), the order and the failures against a fake second box (TestBringUp_RCLI80_SafeOrder,
TestBringUp_RCLI80_FailureRevertsAndNeverConfirms, TestBringUp_RCLI80_PrimaryMustBecomeActive), the revert (TestRevert_RCLI80_StandaloneBack), the API
link after the release (TestBringUp_ROVL5_LinksTheAPIAfterTheRelease; its core in `internal/ctl/hapeer`).
Local bed: V15 (end to end: wire match, both applies, pairing, BACKUP confirmed, failover; 13 of 13 on 2026-11-26), V16 (a refused takeover
reverts the primary at once). Not yet: a rig 1b run (the package install on a pristine box), the dead-man after a killed run.
