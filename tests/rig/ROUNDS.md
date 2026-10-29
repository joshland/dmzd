# Rig rounds

One line per push that starts a collection (`rig-inventory` runs on pushes touching `tests/rig/**`).

| round | commit | note |
|---|---|---|
| 1 | 09d33e1 | first run: runners in Docker (`node:22-bookworm`), container data only |
| 2 | 21a619b | A0 flags the container on all six nodes |
| 3 | this commit | after switching the runners to host mode |
| 4 | 3e4bde0 | host-mode runners: all six nodes healthy; A5 warns for missing tools |
| 5 | this commit | after rig-provision (run 7) installed the tool set |
| 6 | this commit | Docker switched off on all six nodes (stop, mask, remove docker0 and its nft/iptables rules); inventory fails A7 if it returns |
| 7 | this commit | provision prints the runner unit and refuses to stop docker if the runner depends on it (the clients' jobs were killed at "docker off") |
| 8 | this commit | drop-in removes Requires=docker.service from the clients' runner unit, then docker is switched off there |
| 9 | this commit | runner formula fixed (no docker dependency); retry docker-off on the clients, re-collect |
| 10 | this commit | stage 1 on hostc: apply, probe from hosta, inspect, rollback (rig-stage1) |
| 11 | this commit | static addressing: cli1/cli2 done, hosta aborted (its .66 is held by another host); inventory to see the real addresses |
| 12 | this commit | static addressing in an order that avoids held addresses: hostb .67, hostc .68, hosta .66; inventory checks addresses against network.json |
| 13 | this commit | all six nodes to their static pool addresses (rig-network), then collection in the same run; stage 1 is dispatch-only from now on |
| 14 | this commit | reboot with internal-DNS-only: all six nodes back, drop-in present, FallbackDNS empty (run 30) |
| 15 | this commit | stage 1 on hostc green (run 35) after diagnostics, test fixes and the nftables.service idempotency fix; repeating for the two-in-a-row rule |
| 16 | this commit | run 54: the firewall jobs (hosta, hostc, then hostb) lose their logs after the apply and the server fails them; inventory to see the nodes after the dead-man timers |
