<p align="center">
  <img src="assets/dmzd-armor.jpg" alt="dmzd: a penguin in circuit-board armor, a bull on the shield" width="360">
</p>

<h1 align="center">dmzd</h1>
<p align="center"><b>Armor for the edge of your network.</b><br>
One daemon. One file. One firewall, or two that take turns.</p>

<p align="center">
  <a href="https://git.ashbyte.com/Firewallers/dmzd/src/branch/master/docs/QUICKSTART.md">Quickstart</a> ·
  <a href="https://git.ashbyte.com/Firewallers/dmzd/src/branch/master/docs/INSTALL.md">Install</a> ·
  <a href="https://git.ashbyte.com/Firewallers/dmzd/src/branch/master/docs/HA-SETUP.md">HA setup</a> ·
  <a href="https://git.ashbyte.com/Firewallers/dmzd/src/branch/master/examples/README.md">Examples</a> ·
  <a href="https://git.ashbyte.com/Firewallers/dmzd/releases">Releases</a> ·
  GPL-2.0-only
</p>

---

## Why a penguin in armor

Every firewall I have ever trusted had one thing in common: it was boring.
It did the same thing on Tuesday that it did on Monday, and when it changed, it told me what it was about to change before it changed it.

dmzd is my attempt to build that kind of firewall on Arch Linux, and then keep building it until the boring part is the part you can rely on.

You write one file, `gateway.yml`. dmzd reads it, checks it, and renders every config the box needs: nftables, networkd, Kea, DNS, WireGuard, keepalived. Then it shows you the plan.
Nothing is applied until you say so. When you do say so, it applies exactly what it showed you. The rendered files are produced from typed models and compared byte for byte against a pinned reference, so "it does what the plan says" is a test that runs, not a promise I make.

I believe a tool should make the right thing easy and the wrong thing loud. That is the whole design:

- **Validate first.** `dmzctl validate` catches the mistake while it is still a mistake in a text file, not an outage.
- **Plan, then apply.** You see the diff. The apply is the plan, not a surprise.
- **A way back.** The takeover of a live box arms a ten-minute rollback timer. If you cannot reach the machine afterwards, it puts itself back. You do not need to be brave. You need to keep a console open.
- **Read the box, do not guess.** `dmzctl host check` and `dmzctl bootstrap --dry-run` look at what is really there before anything is written.

One daemon (`dmzd`), one CLI (`dmzctl`), a VPN client helper (`dmz-client`), and an optional lease witness for HA (`dmz-witness`). That is the whole cast.

I do not claim it is finished. A firewall is never finished; it is only maintained honestly. But it is a good armor, and it is getting better on purpose.

## Three ways to run it

The same file format, the same commands, the same tests. You pick how many boxes stand between your network and the world.

### Single: one firewall, fifteen minutes

<img src="assets/dmzd-single.jpg" alt="A young penguin in light armor" width="200" align="right">

This is where everyone starts, and for a lot of networks it is where they should stay. A static or DHCP WAN, a LAN with DHCP and DNS, your reservations, your port forwards, and a
firewall that is readable in one sitting. Add a Hurricane Electric IPv6 tunnel if you want one. Install the package, run `dmzctl bootstrap`, edit the file, `dmzctl apply`.

The highlight is how little ceremony it takes. No appliance image, no web wizard that keeps the real config somewhere you cannot read. A text file and a plan.

Start: [examples/standalone/](examples/standalone/) · [Quickstart, part 1](docs/QUICKSTART.md#1-one-firewall)

<br clear="right">

### Shared-HA: two firewalls, one address from your ISP

<img src="assets/dmzd-shared-ha.jpg" alt="A penguin with a shield, surrounded by linked ports" width="200" align="right">

Some providers give you one MAC and one DHCP address, and that is the end of the conversation. Most HA guides stop there too. dmzd does not.

With `ha.wan.shared`, two nodes present a single identity to the ISP. A small guard decides which node holds the WAN, both nodes start as backups, and the conntrack table is kept
in sync, so established connections survive the handover. Your LAN keeps a virtual gateway. Your ISP sees one customer.

That is the hard case, and it works. This is the mode I am proudest of, because it solves the problem people actually have, not the one the documentation would like them to have.

Start: [examples/shared-ha/](examples/shared-ha/) · [HA setup](docs/HA-SETUP.md)

<br clear="right">

### VIP-HA: two firewalls, shared virtual addresses

<img src="assets/dmzd-vip-ha.jpg" alt="A penguin behind a large round shield, ports around the edge" width="200" align="right">

When you control your addresses, you get the classic and the strongest shape: two nodes, a WAN VIP and a LAN VIP carried by VRRP (keepalived). Clients use the VIP as their gateway and
their DNS server and never learn which node answers. The master holds the addresses, the peer keeps the connection table and Kea runs in hot standby.

Pairing is the part I enjoy most. Over IPv6 link-local, the two nodes find each other, you compare a six-digit code on both screens, and confirm. dmzd pins the peer's key and, once pinned,
builds a WireGuard overlay between the pair for its own traffic. No keys pasted into chat. No shared secret sent in the clear on a cable you hoped nobody would touch.

Start: [examples/vip-ha/](examples/vip-ha/) · [Quickstart, part 3](docs/QUICKSTART.md#3-an-ha-pair-over-ipv6-link-local) · [Key rotation](docs/KEY-ROTATION.md)

<br clear="right">

## And the rest of the kit

- **Bootstrap.** `dmzctl bootstrap` drafts the config from the box, and `bootstrap --join` brings up the second node of a pair. [docs/BOOTSTRAP.md](docs/BOOTSTRAP.md)
- **VPN.** WireGuard with the same server key on both HA nodes, so the partner finds the same key behind a moving address.
- **An API and a Terraform provider**, for when the fleet is bigger than the person.
- **Observability.** Metrics, logs and an alert catalogue you can read. [docs/OBSERVABILITY.md](docs/OBSERVABILITY.md)
- **Remote operation.** `dmzctl --host` and `dmz-mcp` over SSH, with a scope per key and no token. [docs/REMOTE.md](docs/REMOTE.md)
- **Honest tests.** Golden files for every example, an identical error list for every error case, differential tests against the original formula, and a rig of real nodes.

## What you will want to know

- Arch Linux only, today.
- Keep a console open on the first takeover.
- Read the plan. I mean it.

If you are the one who gets the call when the network goes quiet, this was built with you in mind. Take a box, point it at a text file, and let it earn your trust one boring Tuesday at a time.

---

## Working on dmzd

dmzd is the Go rebuild of the dmz firewall formula. Rules and conventions are in [CLAUDE.md](CLAUDE.md), the task order in [docs/PLAN.md](docs/PLAN.md), decisions in
[docs/OPEN-QUESTIONS.md](docs/OPEN-QUESTIONS.md). Builds, CI and releases: [docs/CI.md](docs/CI.md), [docs/RELEASING.md](docs/RELEASING.md), [docs/FORGEJO-SETUP.md](docs/FORGEJO-SETUP.md).
Setting up a box and a pair: [docs/INSTALL.md](docs/INSTALL.md), [docs/BOOTSTRAP.md](docs/BOOTSTRAP.md), [docs/HA-SETUP.md](docs/HA-SETUP.md), [docs/KEY-ROTATION.md](docs/KEY-ROTATION.md).

## Commands

- `tools/dev-setup.sh`: install the development requirements on Arch (the packages CI uses, the Go modules, staticcheck and govulncheck); `--check` reports only.
- `make check`: gofmt, go vet, staticcheck, tests with `-race`. `make build`, `make test`, `make vuln` (govulncheck).
- `make sync-reference`: refresh `reference/` from the formula (`FORMULA=path`, default `../dmz-formula`); refuses when the formula's test data is uncommitted.
- `make golden`: the golden tests. They live in `internal/golden`: reference integrity (passes), and the render and error-golden harnesses, which skip per
  example until `golden.RenderFunc` / `golden.ErrorsFunc` are set by the implementation (T2, T4, T5).
- `tools/yamldump.py FILE...`: PyYAML's load of each file, the oracle of the loader's differential test.
- `tools/pyvalidate.py FILE...`: the formula's `validate` on many configs in one process, the oracle of the validator's differential test (`DMZ_DIFF_FULL=1` runs all ~13000 mutations).
- `DMZ_DIFF_ANSIBLE=1 go test ./internal/apply`: applies rendered plans with the formula's Ansible role and with dmzd's engine under a scratch root and compares the file trees (about 30 s per example; `DMZ_DIFF_FULL=1` runs all).
- `tools/pymodel.py FILE...`: the formula's resolved model (fields and derived properties) as JSON, the oracle of `internal/model`'s differential test.
- `tools/pyref.py render CONFIG OUTDIR` / `tools/pyref.py validate CONFIG`: what the formula does for any config (`--formula DIR` or `$FORMULA`).
