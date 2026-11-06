# Archify documents

Archify (https://github.com/tt-a1i/archify) is a separate agent skill that turns a typed JSON source into one interactive HTML file. dmzd produces the source from a validated config; the user renders it.

    dmzctl diagram gateway.yml --out fw-a.architecture.json

The file is an Archify `architecture` source: `schema_version: 1`, `diagram_type: architecture`, a grid layout, components (internet, firewall nodes, one per LAN zone, routed remote networks, tunnels, OSPF/BIRD), boundaries (the HA pair), connections (uplink, LAN, HA as dashed, DNAT/SNAT/route labels) and cards (addressing, policy, services, routing). It holds addresses and policy only: never a secret, a `*_file` content or a key.

Render it: if the Archify skill is installed, ask it to "render fw-a.architecture.json as HTML"; if not, the user installs it from https://archify.si (their choice; do not install it for them without being asked) and runs its checker/renderer. For a pair, make one diagram from each node's file or from the shared view and say which.

Other documents on request (plain Markdown, no secrets): an addressing table, the firewall policy in words, the list of forwards, a runbook ("what to do when node A fails"), the migration report for an OPNsense move.
