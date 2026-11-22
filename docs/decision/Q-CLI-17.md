---
id: Q-CLI-17
title: "dmzctl emergency listen-on INTERFACE: the interface is mandatory and positional, a private address and source default are allowed, a public one needs an explicit address and source"
status: decided
raised: 2026-11-21
decided: 2026-11-21
decider: owner
blocks: [R-CLI-58]
spec: [spec/cli.md, contracts/emergency-listener.md]
related: [Q-CLI-15, R-API-13, R-API-8]
superseded_by:
---

# Q-CLI-17: The shape of `dmzctl emergency listen-on`

## Question

R-CLI-58 (Q-CLI-15) takes `--iface`, `--address` and `--from` and requires all of them. In the field that is more typing than an out-of-band path should need on a private management network, and
it adds an address when the interface has none. What should a private network need, what should a public one need, and what if the interface has no address?

## Decision

Owner (2026-11-21), verbatim: "For private address ranges, emergency listen-on we should allow all RFC1918 addresses by default, we should make interface manatory - for public addresses we should have an explicit --address and require a --from before operations. IF there are not addresses on the IFace we should error and exit."

What it means (the details are mine, to be confirmed or changed by the owner when built):

1. **The interface is mandatory and positional: `dmzctl emergency listen-on INTERFACE`** (owner, later the same day, verbatim: "iface should be a positional argument, not a flag. \"dmzctl emergency listen-on [interface]\""). There is no `--iface` flag and no default interface.
2. **A private address needs nothing else.** Without `--address` the listener uses the IPv4 address already on the interface; if that address is RFC1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), `--from` defaults to **all RFC1918
   networks**. With several private addresses on the interface, `--address` names one (the command says which exist).
3. **A public address needs both.** An address that is not RFC1918 is used only when `--address` names it explicitly, and `--from` is then **required** (never defaulted, still never `0.0.0.0/0` or `::/0`), before anything is done.
4. **An interface with no address is an error.** The command says so and exits non-zero; it changes nothing. (`--address` may still name an address that the interface does not have yet, but only on an interface that already has one:
   the address is then added for the time of the listener and removed with it, as today.)
5. **A WAN-side interface** keeps R-CLI-58's rule: `--from` is always required there, whatever the address.
6. `--from` may be given more than once (several networks); the expiry, the one-time token and the alerts are unchanged.

## Actions

- [x] Owner answered (2026-11-21).
- [ ] Spec: R-CLI-58 and the contract's section 2 and 3 (defaults, the refusals), `dmzctl help emergency`, the tests of the validation table.
