# Contract: the emergency API listener

**Status:** built, gap (2026-11-21; the gap named in R-CLI-58: the rule returns within 5 s of an apply). Component specs: [../spec/cli.md](../spec/cli.md) R-CLI-58, [../spec/api.md](../spec/api.md) R-API-13, [../spec/security.md](../spec/security.md) R-SEC-45, [../spec/doctor.md](../spec/doctor.md) R-DOC-7. Decision: [Q-CLI-15](../decision/Q-CLI-15.md).

## 1. Parties and direction

The **admin at the console** (root) starts it with `dmzctl emergency listen-on`; `dmzd` runs the listener and the firewall rule; a **remote client** (the admin's workstation, `dmzctl --host`, Terraform) uses it. The remote client talks to the listener; nothing else is opened.

## 2. Transport and authority

- TLS to the stated address and the API port, the certificate of R-API-3, bearer token of scope `apply` generated for this listener only (R-SEC-45), printed once on the console.
- Authority to start, change or stop it: root on the box. Authority to use it: the source networks (`--from`, or all of RFC1918 by default, Q-CLI-17) and the token.
- It admits only the source networks, only the API port, only on the stated interface. Wildcard addresses, names and the match-all networks are refused.

## 3. Messages

Command: `dmzctl emergency listen-on INTERFACE [--address ADDR] [--from CIDR]... [--for DURATION]`; the request to the daemon (`POST /v1/emergency`) carries `iface`, `address` (may be empty), `from` (a list; may be empty) and `seconds`, and the daemon resolves the defaults and validates again (it never trusts the client); `emergency off`; `emergency status` (address, interface, source networks, time left, the token's age; never the token).

## 4. Semantics

- the INTERFACE argument is mandatory (positional; a missing one is a usage error that lists the interfaces with an address) and must have at least one address (read with `ip -j addr show dev IF`); otherwise the command errors, exits non-zero and changes nothing (Q-CLI-17).
- Without `--address` the listener uses the interface's IPv4 address when it is RFC1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16); with several private addresses the command lists them and asks for `--address`. A public address is used only when `--address` names it.
- Without `--from`, a private address on a non-WAN-side interface admits all three RFC1918 networks. A public address, an IPv6 address and a WAN-side interface (an address of the interface is WAN-side, R-API-8) need `--from`, checked before anything is done. `--from` may be repeated; several networks are one temporary rule with an anonymous set (`ip saddr { a, b, c }`). `0.0.0.0/0` and `::/0` stay refused.
- The address is added to the interface only when it is not there already (`--address` may name an address the interface lacks, on an interface that already has one), and removed at the end only when the listener added it.
- The firewall rule is one temporary rule, added with the listener and removed with it, **also after a restart of dmzd** (the state is kept and rechecked at start; an expired listener is removed at start, one with time left is re-established).
- A WAN-side interface or address is allowed only with `--from` and under a hard maximum lifetime (R-API-13); the default and the maximum are fixed in the spec when built.
- One listener at a time; a second `listen-on` is refused with the first one's state.
- It is allowed on a Terraform-managed box (R-CLI-57); it does not rewrite the managed document.

## 5. Failure behaviour

- The address cannot be added, the rule cannot be rendered or the listener cannot bind: nothing is left behind, the command says which step failed and exits non-zero.
- The clock ends while the admin works: the listener closes, in-flight requests finish within a short grace, the rest are refused; the admin starts it again.
- A crash of dmzd while open: at restart the state is read and the listener is either re-established for the time left or removed. Built: re-established when the expiry is in the future (same address, port, expiry and token, the rule once), removed with the reason logged otherwise (`TestRecover_RCLI58_ReestablishesForTheTimeLeft`, `TestRecover_RCLI58_RemovesAnExpiredOrphan`).
- Doctor raises a critical finding for as long as it is open (R-DOC-7).

## 6. Versioning

The `emergency` verb is the home for later dr and bootstrap options; each is its own subcommand with its own requirement and does not change this contract.

## 7. Tests

Tests (R-CLI-58): `TestResolve_RCLI58_Q_CLI17`, `TestStart_RCLI58_Q_CLI17_DefaultFromIsAllRFC1918`, `TestStart_RCLI58_Q_CLI17_DaemonRefusesWanSideWithoutFrom`, `TestListenOn_RCLI58_Q_CLI17_RepeatedFrom`, `TestListenOn_RCLI58_Q_CLI17_SeveralPrivateAddresses`. Also: refusals (wildcard, name, match-all network, WAN side without `--from`); the rule and the listener exist only for the stated source and port; they are removed at expiry, at `off` and at the end of the time after a restart; the added address is removed only if it was added; allowed on a managed box; the token is printed once and never logged; doctor shows it open.
