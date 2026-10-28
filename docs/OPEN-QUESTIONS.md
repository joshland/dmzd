# Open questions and decisions (dmzd)

The index of the questions the owner answered while dmzd was built, and the ones still waiting. The records are in [decision/](decision/); the formula's own
list is `../dmz-formula/docs/OPEN-QUESTIONS.md`.

## Open

| Id | Status | Question | What is needed |
|---|---|---|---|
| `../dmz-formula/docs/decision/Q-RIG-3.md` | Open (2026-10-28) | Rig phases V and W fail with dmzd: the rig's VLAN path (V, fails with the formula too) and what clears hostb's conntrack entries (W, intermittent) | The owner checks the Proxmox VLAN path and chooses the parity gate; the record is in the formula repository. |

## Decided

| Date | Id | Question | Decision |
|---|---|---|---|
| 2026-10-27 | [Q-CLI-4](decision/Q-CLI-4.md) | dmzctl in-process or an API client | in-process now, API long term, local stays an option for root on the node |
| 2026-10-27 | [Q-CLI-5](decision/Q-CLI-5.md) | `dmz-setup --edit`, no HA | `enabled: false` and keep the rest; `--purge-ha` removes it |
| 2026-10-27 | [Q-CLI-6](decision/Q-CLI-6.md) | `--edit` and several LAN zones | required eventually; refused with a message until then |
| 2026-10-27 | [Q-CLI-7](decision/Q-CLI-7.md) | new HA secret on every `--edit` of the primary | keep it |
| 2026-10-27 | [Q-CLI-8](decision/Q-CLI-8.md) | request commands with an invalid config | refuse |
| 2026-10-27 | [Q-CLI-9](decision/Q-CLI-9.md) | small differences of the Go CLI and daemons | logged in DEVIATIONS.md |
| 2026-10-27 | [Q-FW-7](decision/Q-FW-7.md) | explain NAT line; R-VPN-26 case 1 in the renderer | explain follows the rules; renderer follows the reference until parity, then dmzd changes it |
| 2026-10-27 | [Q-HA-5](decision/Q-HA-5.md) | guard control socket on exit; the reload race | leave the socket; race fixed |
| 2026-10-27 | [Q-CLI-10](decision/Q-CLI-10.md) | `dmzctl status` when a tool is missing | show what can be shown, with a `! <tool> not available` line per missing tool |
| 2026-10-27 | [Q-CLI-11](decision/Q-CLI-11.md) | `vpn explain --from` outside the peer's networks | refuse; `--from` joins R-CLI-28 |
| 2026-10-27 | [Q-PKG-1](decision/Q-PKG-1.md) | the apply engine on other distributions | Arch only until the next phase; container builds in the order Fedora, Ubuntu, Debian, CentOS |
| 2026-10-27 | [Q-RIG-2](decision/Q-RIG-2.md) | where the dmzd rig harness lives | in the formula's harness behind an `impl` switch (the owner allows editing it) |
