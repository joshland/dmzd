---
id: Q-CFG-16
title: "The hostname as a fully qualified name, the system hostname, and the shell prompt"
status: decided
raised: 2026-12-15
decided: 2026-12-15
decider: owner
blocks: []
spec: [validation.md R-VAL-20, config.md, dns-names.md]
related: [Q-WEB-16, Q-CFG-11]
superseded_by:
kind:
---

# Q-CFG-16: The hostname as a fully qualified name, the system hostname, and the shell prompt

Decision: hostname: takes a full name; dmzd sets the system hostname on Debian, Fedora and Arch; prompt: short|full per node in node.yml.

## Question

Owner, 2026-12-15: "The dmzd node has a hostname and a domain name. I expect people to be managing multiple boxes; and I think the hostname should be the FQDN. We can use the short name by default, but we my want the cli prompt to optionally include the whole name."

How is a node's fully qualified name written, does dmzd set it on the system, and how does the login prompt choose between the short and the full name?

## Context

- `hostname:` (node.yml, R-CFG-58) is one label (R-VAL-20, HOSTNAME in validation.md). There is no node-wide domain: each LAN has its own `lan[].domain` (examples/home: `home.arpa`).
- dmzd does not set the system's hostname: nothing writes `/etc/hostname` or `/etc/hosts`, or calls `hostnamectl`. `hostname:` is used inside dmzd's output only: the box's own name on each LAN (`<hostname>.<lan domain>`, internal/render/dnsdist.go), keepalived's `router_id`, the log shipper's node label. The web page's System tab (R-API-28) edits that key, so today it does not change the name a login shows.
- dmzd already renders login environment: `/etc/profile.d/10-tz.sh` (R-TIME-17).

## Options

1. **Where the full name is written.**
   - A. `hostname:` takes a fully qualified name (`gw1.example.net`) or one label. The short name is its first label and stays what needs a label (the LAN names, router_id). One key, as the owner put it; each node of a pair writes its own.
   - B. `hostname:` stays one label; a new top-level `domain:` (dmzd.yml, shared by a pair) makes the full name `<hostname>.<domain>`. Two keys; a pair cannot get two different domains by mistake.
2. **The system hostname.**
   - A. dmzd sets it: the static hostname is the short name (`/etc/hostname`, `hostnamectl`), and `/etc/hosts` gets `127.0.1.1 <full> <short>` so `hostname -f` gives the full name. A change on the page then shows at the next login.
   - B. dmzd leaves the system hostname to the installer, as today.
3. **The prompt.** A key `prompt: short | full` (default `short`): `full` renders `/etc/profile.d/20-prompt.sh` that puts `\H` (the full name) in the shell prompt instead of `\h`; `short` renders nothing (the distribution's prompt, which shows the short name). Shared in dmzd.yml, or per node in node.yml.

## Recommendation

1A, 2A, and 3 with the key in dmzd.yml (a site's boxes and both nodes of a pair look the same). Without 2A the prompt key has nothing to show: the system name would not follow the configuration. Single-label configurations render byte for byte as today except for the new `/etc/hostname` and `/etc/hosts` lines, which change every golden's file list (a golden change under the rules in CLAUDE.md). The web page's header and tab title would show the full name.

## Decision

Point 2, owner (2026-12-15), verbatim: "We should cause dmzd to manage the hostname - on debian, fedora, and arch"

Points 1 and 3, owner (2026-12-15), answering the two options put to them: point 1 "hostname: gw1.example.net (Recommended)"; point 3 "node.yml, per node".

- Point 1 is A: `hostname:` is one label or a full name (R-VAL-20, at most 63 characters, the kernel's limit); its first label is the box's name on each LAN.
- Point 2 is A: dmzd sets the system hostname on Debian, Fedora and Arch (R-CFG-64): `/etc/hostname` is the name as written (so a prompt's `\h` shows the first label and `\H` the whole name), `/etc/hosts` maps it to 127.0.1.1, and `hostnamectl set-hostname` applies it.
- Point 3: `prompt: short | full` (default short) is a node key in node.yml, schema 2 (R-CFG-65).

**`/etc/hosts` entries of an admin (2026-12-16, report-143).** Option 2A rendered the whole `/etc/hosts`, which removed entries the rig nodes need. Asked whether dmzd should keep them, the owner answered, verbatim: "the added /etc/hosts entries are needed for stability.  I think htat it's only git.ashbyte.com.  The alternative is to put it into every single test run.  For simplicity, we should merely consider it an architectural quirk"

Read as: the entries stay in the node's own file, so dmzd keeps them (R-CFG-64, 2.5.1), and no test run writes them; the rig's entry is a documented quirk (docs/ci/RIG-NETWORK.md).

## Actions

- [x] Spec and build: dmzd sets the system hostname (`/etc/hostname`, `hostnamectl`, `/etc/hosts`): R-CFG-64, on `ui-dev`.
- [ ] Checked on a Debian, a Fedora (SELinux module 1.5.4) and an Arch box (R-CFG-64, R-CFG-65 gaps).
- [x] Spec: R-VAL-20 (a full name), the system hostname and the prompt requirement; goldens with their test and GOLDEN-CHANGES.md row.
