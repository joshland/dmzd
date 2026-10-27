# Deviations

Differences from the pinned reference that a decision record allows for dmzd only.

| Decision | What differs | Since commit |
|---|---|---|
| Q-APPLY-8 (1) | Turning `ha.wan.shared` off stops and disables `dmz-ha-guard.service` (the formula leaves it running). The engine adds the unit as `enabled: false, state: stopped` to the `ha` component when the plan no longer has it; a host without the unit is not an error. Plan and goldens are unchanged. | T6 |
| Q-APPLY-8 (2) | Removing a stale file acts on what it was: a removed `/etc/systemd/network/*` notifies `reload networkd`, a removed `/etc/sysctl.d/*` notifies `reload sysctl`, a removed `.timer` or `.service` under `/etc/systemd/system` is disabled and stopped first (the formula only runs `daemon-reload`, R-APPLY-42). | T6 |
| Q-APPLY-8 (3) | When a file fails its `validate` part-way through a component, the handlers notified by the files already installed still run before the apply fails (the formula loses them: the next apply sees those files unchanged, R-APPLY-28). | T6 |
| Q-APPLY-8 (4) | `/etc/systemd/system/dmz-vpn@.service` is owned: stale removal deletes it when the plan no longer has it (the formula keeps it, R-APPLY-41). The plan's `owned_globs` in the goldens are unchanged; the engine adds the glob. | T6 |
