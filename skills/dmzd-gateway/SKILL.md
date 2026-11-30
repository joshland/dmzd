---
name: dmzd-gateway
description: Build, validate and document a dmzd firewall configuration (gateway.yml, schema v2) for a single firewall or an HA pair, including routes, NAT, OSPF and VPN. Use when the user wants to set up, change, review or explain a dmzd gateway, migrate from OPNsense, diagnose a running box (HE tunnel, WAN lease, HA pair, after an upgrade), or make an architecture diagram for Archify. Keeps every key, password and token out of the conversation.
---

# dmzd gateway: generate, validate, document

dmzd renders and applies a firewall/router from one file, `gateway.yml`. This skill gets the user from "I have a box" to a validated file fast, and can draw it.
Always write **`schema_version: 2`** (the standard; v1 is legacy input only).

## The one rule: secrets never pass through you

The config holds **paths** (`*_file`), never secrets. You must not:
- ask the user to paste a password, key, token or certificate, or accept one if offered (tell them to stop and run the command below);
- read, `cat`, `grep`, `head`, copy or hash any secret file, or anything under `/etc/dmz/` that is not `gateway.yml`, or `~/.config/dmz/`;
- put a secret value, or a key-looking string, into `gateway.yml`, a diagram, a command line or a message.

The user makes secrets themselves, in their own terminal (in Claude Code they type `!` before the command so the output stays theirs):

    ! dmzctl secret generate /etc/dmz/ha/vrrp.secret            # random value, written 0600, prints only the path
    ! dmzctl secret generate /etc/dmz/wg.key --kind wg     # a WireGuard private key
    ! dmzctl secret set /etc/dmz/he/update.secret                 # asks for the value with no echo; refuses a pipe
    dmzctl secret check                                    # safe: names, status, mode and size only, never content

Tell them what each file is for (`dmzctl secret check` says), never the content. Suggest the `permissions.deny` snippet in `references/secrets.md` so a mistake cannot read them. If the MCP server `dmz-mcp` is available, its tools are the safe way to validate, plan and (only if enabled) apply: they redact every result.

## Workflow

1. **Find out the topology** (ask in one short batch, not one at a time). Pick the template in `references/topologies.md`:
   - `single`: one firewall; `vip-ha`: two firewalls sharing a WAN and LAN address (VRRP); `shared-ha`: two firewalls behind an ISP that gives one MAC and one DHCP address.
   - Facts you need: NIC MACs (`ip -br link` on the box), WAN (static address/prefix/gateway, or `dhcp`), LAN zones (name, CIDR, domain, DHCP range, DNS on/off, reservations), VLANs (as `links`), port forwards, networks reached through a router (`routes:`), IPv6 (HE tunnel, SLAAC, PD), VPN, OSPF/BIRD, HA pair details.
   - Migrating from OPNsense: run `dmzctl migrate opnsense --in config.xml --out DIR --mac DEV=MAC ...` first; it writes `gateway.yml` and `migration-report.md` (what it did not migrate). Work from those. It never copies secrets.
2. **Write `gateway.yml`** from the template. Comment the choices. Use `references/keys.md` for the shapes; when unsure, look at `examples/` in the dmzd repo or run `dmzctl validate` and read the error (they are specific). Defaults to remember: a LAN zone has DHCP **on** unless `dhcp: {enabled: false}`; a zone name cannot be `lan`/`wan`; with `link:` the WAN takes no `name`.
3. **Validate**: `dmzctl validate FILE` (or the MCP tool `dmz_validate`). Fix every error, re-run until it prints nothing. Placeholders such as `FILL-IN-MAC-OF-ix0` are errors on purpose: ask the user for the real value.
3a. **Features** (R-AI-7): `dmzctl features FILE` (or the MCP tool `dmz_features`) lists what the file uses and what it does not. Offer the suggestions in the order given: the time service and CAKE shaping first, then DHCP and DNS tuning, monitoring and HA, then the medium ones. Core plumbing (VIPs, DNAT, SNAT) is never pushed. Say what each gains in a sentence, accept a "no" at once (a declined feature is not raised again), and re-validate after any change. It is advice: nothing is required.
4. **Secrets**: `dmzctl secret check FILE`; give the user the exact `generate`/`set` commands for each missing file. Never look at the files.
5. **Review**: `dmzctl -c FILE apply --check` shows what would change (needs the box); it changes nothing. Applying is the user's decision: mention that dmzd rolls back by itself after 5 minutes unless they confirm, and that two nodes need the same shared sections.
6. **Document** (on request): `dmzctl diagram FILE --out NAME.architecture.json` writes an Archify source (see `references/archify.md`). The user renders it with the Archify skill. Never put secrets or key files in a diagram.

## Diagnose a running box

When something on a live box does not work, read before you suggest: `dmz_test` (the self-test; `sudo dmzctl test` without MCP),
`dmz_status` and `dmz_get_config` over MCP, or the read-only commands in `references/troubleshooting.md` (the user runs them and pastes the
output). Match the symptom to its row there, say what it means and what the user runs to fix it. Known patterns: after a package upgrade
nothing rendered changes until an apply; the HE tunnel's `good 127.0.0.1` (the broker could not ping the WAN) and `update last never`; a WAN
whose DHCP lease expired; an HA peer whose heartbeat or overlay address went quiet. Never read a secret file to check it, and leave every
apply, restart and secret to the user. On the box most commands need root: give them with `sudo`; a command that needs it and is run
without says so in one line (`... needs root: run sudo dmzctl ...`), and `status` without root is a partial view.

## Trends, error rates and tuning

When the user sees something like an error rate, a slowdown or a resource that runs out, measure before you explain (R-AI-9, all read only):

1. `dmz_observability`: what can be read (dmzd's three metric sets; a Prometheus with the dmzd jobs; Grafana). It says what is missing and how to add it.
2. **Now**: `dmz_rates` (default preset errors: which counter moves, on which interface, unit or CPU, how fast; no Prometheus needed), then
   `dmz_metrics` with `match` for the detail (`set: node_slow` for NIC driver errors, softnet drops, TCP/UDP problems; `match: ^dmz_unit_` for
   what each service costs).
3. **History**: `dmz_prom_range` with `rate()` or `increase()` over the window the user names: when it started, whether it is steady, growing or
   spiky, and what moved at the same time (compare traffic, CPU softirq, conntrack fill, a service's restarts). `dmz_prom_query` for one moment.
4. `dmz_alerts` for what dmzd itself raised; `dmz_grafana_links` to hand the user the dashboard for that window (system first).

On an HA pair, `dmz_sync_status` says whether the two nodes' shared configuration differs (drift), which node is MASTER and whether sync is
switched off on purpose. The fix of a drift is always on the primary: correct it there, and the user runs `sudo dmzctl ha sync push` on it.
Never suggest editing the standby (BACKUP) node (Q-HA-38).

Read the numbers before naming a cause, and say which counter supports it. `references/metrics.md` maps the common counters to their meaning and fix.

## Habits

- Short, specific questions; propose defaults the user can accept (RFC 5737 addresses only in examples, never invent real ones).
- Do not apply, restart or touch the live box unless the user asks; never dispatch rig or CI runs.
- One file per node for HA pairs; the shared sections (firewall, vpn, dns) must match.
- Say plainly what you did not verify (nothing here proves the firewall behaves; the validator checks the file, not the network).

References: `references/topologies.md`, `references/keys.md`, `references/secrets.md`, `references/archify.md`, `references/troubleshooting.md`, `references/metrics.md`; `scripts/validate.sh` wraps the validate step (uses `dmzctl`, or `dmz-mcp` tools when present).
