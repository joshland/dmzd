#!/usr/bin/env python3
"""Generate .forgejo/workflows/rig-suite.yml (the suite is many near-identical jobs: one story per node per
phase, one cleanup per node per phase, in a chain). Run it after changing the phases or nodes:

    python3 tests/rig/genwf.py            write the workflow
    python3 tests/rig/genwf.py --check    exit 1 if the file on disk is out of date
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "..", ".forgejo", "workflows", "rig-suite.yml")
PHASES = [("A", ["hosta", "hostc", "cli1", "cli2", "cliw"], 210),
          ("B", ["hosta", "hostb", "cli1", "cliw"], 90),
          ("C", ["hosta", "hostc", "cli1", "cli2", "cliw"], 150),
          ("V", ["hosta", "cli1", "cliw"], 40),
          ("W", ["hosta", "hostb", "cli1", "cliw"], 170),
          ("S", ["hosta", "hostb", "cli1", "cliw"], 420),
          ("L", ["hosta", "hostb", "cli1", "cliw"], 120),
          ("N", ["hosta", "hostb", "cli1", "hostc", "cli2", "cliw"], 150),
          ("K", ["hosta", "hostb", "cli1", "cliw"], 60),
          ("H", ["hosta", "hostb", "cli1", "cliw"], 200),      # internal BGP on the vip-ha pair (suite_h.py, Q-RTG-1 H2); before R and Z, which end with reboots
          ("O", ["hosta", "hostb", "cli1", "cliw"], 200),      # four BGP peers in a routing zone on the vip-ha pair (suite_o.py; the owner's OPNsense pivot)
          ("I", ["hosta", "hostb", "cli1", "cliw"], 150),      # features with unit/netns/bed evidence only, on the real pair (suite_i.py): NAT-leak guard, pair CA, DHCP to the VIP, ha sync push, local_ports, LLDP; before R and Z
          ("SP", ["hosta", "hostb", "cli1", "cli3", "cliw"], 90),      # split-ha with firewall.publish, two clients (suite_sp.py; Q-FW-20, Q-HA-48)
          ("J", ["hosta", "hostb", "cliw"], 90),               # dmzd-webbs on two machines: pairing, the paired save (suite_j.py)
          ("R", ["hosta", "hostb", "cli1", "cliw"], 150),      # boot and fallback timing, NO reboot (suite_r.py; docs/ci/TESTING.md "Boot and fallback timing")
          ("Z", ["hosta", "hostb", "cli1", "cliw"], 90)]       # cold boots: REBOOTS hostb (B1), then hosta (B2); the boot chain below; announce first (stage 4b)

sys.path.insert(0, HERE)
import rigprofile  # noqa: E402

PROFILE = ""            # "" = the main rig (rig-suite.yml); "sa" = the shared-ha rig (rig-sa-suite.yml: phases W, S, L, N); "single" = the single-node lane (rig-single-suite.yml: phase T)
SA_PHASES = list(filter(lambda ph: ph[0] in ("W", "S", "L", "K"), PHASES)) + [("H", ["hosta", "hostb", "cli1", "cliw"], 200), ("N", ["hosta", "hostb", "cli1", "cliw"], 150), ("I", ["hosta", "hostb", "cli1", "cliw"], 150), ("WT", ["hosta", "hostb", "cli1", "cliw"], 90), ("MW", ["hosta", "cli1", "cliw", "isp2"], 60)] + list(filter(lambda ph: ph[0] in ("R", "Z"), PHASES))    # W, S, L, K, H, N, I, WT (WT: the lease witness, sa only; no hostc, cli2 on the sa rig)
# the coordinator builds dmzd and the Kea hook: a cold Go and Zig cache took more than 10 minutes (run 1888, killed in the zig build)
COORD_MINUTES = 25
SINGLE_PHASES = [("T", ["hostc", "cli2", "clic"], 90), ("U", ["hostc", "cli2", "clic"], 60), ("Y", ["hostc", "cli2", "clic"], 150)]      # the single-node lane (rig-single-suite.yml, profile single): hostc the DUT, cli2 the LAN client, clic the coordinator and WAN side
XRIG_PHASES = [("X", ["hosta", "hostb", "cli1", "hostc", "cli2", "cliw"], 300),
               ("IP", ["hosta", "hostb", "cli1", "hostc", "cli2", "cliw"], 300)]      # the cross-rig phase (rig-xrig-suite.yml, profile xrig)
XRIG_OUT = os.path.join(HERE, "..", "..", ".forgejo", "workflows", "rig-xrig-suite.yml")
MESH_PHASES = [("M", ["hosta", "hostb", "cli1", "hostc", "cli2", "sa-a", "sa-b", "sa-cli", "sa-isp", "cliw"], 420)]   # the integration mesh (profile mesh)
MESH_OUT = os.path.join(HERE, "..", "..", ".forgejo", "workflows", "rig-mesh-suite.yml")
FAILOVER_PHASES = [("F", ["hosta", "hostb", "cli1", "hostc", "cli2", "sa-a", "sa-b", "sa-cli", "sa-isp", "cliw"], 480),
                   ("G", ["hosta", "hostb", "cli1", "hostc", "cli2", "sa-a", "sa-b", "sa-cli", "sa-isp", "cliw"], 480)]   # manual, then violent
FAILOVER_OUT = os.path.join(HERE, "..", "..", ".forgejo", "workflows", "rig-failover-suite.yml")
PERF_PHASES = [("P", ["hosta", "hostb", "cli1", "hostc", "cli2", "sa-a", "sa-b", "sa-cli", "sa-isp", "cliw"], 60),
               ("Q", ["hosta", "hostb", "cli1", "hostc", "cli2", "sa-a", "sa-b", "sa-cli", "sa-isp", "cliw"], 60)]   # accounting on, then off
PERF_OUT = os.path.join(HERE, "..", "..", ".forgejo", "workflows", "rig-perf-suite.yml")
BOOT_REBOOTS = {("Z", "hostb")}          # phase Z: this node's story job ends with a reboot (the E pattern: the step after it reboots; the boot chain's jobs start when the runner is back)
REBOOTING = {"G": {"hosta", "sa-a"}}     # the violent phase reboots these masters: the stop job does not wait for their cleanups
COORD_ADDR = MAIN_COORD_ADDR = rigprofile.load_net("")["nodes"]["cliw"]["ens18"].split("/")[0]
DMZD_STATE = "/var/lib/dmz-rig"
DMZD_IF = "${{ inputs.impl == 'dmzd' }}"

HEAD = """# The rig suite (docs/ci/TEST-PLAN.md): multi-node stories that run as parallel jobs and meet at barriers on the
# coordinator on cliw (tests/rig/coord.py). GENERATED by tests/rig/genwf.py: edit that, not this file.
#
# Starts by manual dispatch, or by a push that changes tests/rig/SUITE (the file says which phases run:
# `phases: A B C`). A dispatch may carry the `suite` input, which REPLACES the committed SUITE for that run (lines separated by
# `;`, for example `phases: A V; only A: apply clients lanfw nat; he: off`), so a light run needs no commit and no push; empty =
# the committed file. The `impl` input (formula, the default, or dmzd) picks what the suites run against: the Ansible role, or a build of
# the Go rebuild (https://git.ashbyte.com/Firewallers/dmzd at `dmzd_ref`, built on cliw by tests/rig/dmzd_build.py, fetched by every
# node job). DANGER: it reconfigures the firewall nodes and the clients' isonet NICs. Every DUT arms a
# dead-man timer first, and every phase ends with cleanup jobs that run even when the phase failed.
#   A  hosta + hostc as firewalls: LAN client abilities, DHCP, DNS, firewall, NAT, forwards, SNAT, logging, perf
#   B  hosta + hostb as an HA pair (WAN VIP, LAN VIP): failover, session survival, a web service with HA
#   C  WireGuard: cli1<->hosta, cli2<->hostc road warriors (dmz-client), policy, egress, site-to-site
#   V  VLAN: hosta's LAN is VLAN 20 on ens19 (links:), cli1 tagged on it
#   W  HA with a shared WAN port: hosta + hostb behind a fake ISP gateway on cliw (one MAC, one DHCP address; docs/spec/shared-wan.md)
#   L  Link-local HA (Q-HA-9) on phase W's fixture: ll paths, ha pair, a wrong key, one path cut, all cut (dmzd only)
#   N  New features of dmzd 1.24: zone sync, DNS names daemon, advertise_peer, v2 NAT and routes, remote CLI, dmzd-tools, the time service TM1..TM4 (dmzd only; docs/ci/RIG-CAMPAIGN-2026-11.md)
#   K  DHCP/DNS storm: thousands of leases in seconds, then the lease names, dnsdist and the standby (dmzd only; docs/ci/TESTING.md "DHCP/DNS storm")
#   WT the lease witness dmzd-witness on the shared-ha rig only (suite_wt.py; docs/dev/WITNESS-PLAN.md)
#   MW multi-WAN on sa-a alone, rig-sa-isp2 the second ISP (suite_mw.py; R-MWAN-9)
#   SP split-ha with firewall.publish on rig-1, with both clients (suite_sp.py; dmzd only)
#   I  2.0.x features with unit/netns/bed evidence only, on the pair: NAT-leak guard, pair CA, DHCP sent to the VIP, ha sync push, firewall.local_ports, LLDP (dmzd only; docs/ci/TESTING.md "Phase I")
#   D  A8: hostb loses its network on purpose and the dead-man timer must restore it
#   E  C3: hostb, configured, reboots; the ruleset, services and addresses must come back (`c3: broken` tests the timer)
name: rig-suite
on:
  workflow_dispatch:
    inputs:
      suite:
        description: "replaces tests/rig/SUITE for this run: lines separated by ;  (e.g. phases: V; he: off). Empty = the committed file"
        type: string
        default: ""
      impl:
        description: "what the suites run against: dmzd (the Go build of this repository; formula is no longer in this tree)"
        type: choice
        options: [dmzd]
        default: dmzd
      dmzd_ref:
        description: "branch, tag or sha of this repository to build (letters, digits and . _ / - only); empty = the dispatched commit"
        type: string
        default: ""

concurrency:
  group: rig
  cancel-in-progress: false

jobs:
"""

FETCH = """      - name: Fetch the commit
        run: |
          set -eu
          rm -rf src && git init -q src && cd src
          export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.extraHeader GIT_CONFIG_VALUE_0="Authorization: token ${{ github.token }}"
          git fetch -q --depth 1 "${{ github.server_url }}/${{ github.repository }}.git" "${{ github.sha }}"
          git checkout -q FETCH_HEAD
          if [ -n "${SUITE_INPUT:-}" ]; then
              rest=$(printf '%s#' "$SUITE_INPUT" | tr -d 'A-Za-z0-9 :;,._=-')
              [ "$rest" = "#" ] || { echo "the suite input has characters that are not allowed (letters, digits, space and : ; , . _ = - only)"; exit 1; }
              printf '%s\\n' "$SUITE_INPUT" | tr ';' '\\n' | sed 's/^ *//' > tests/rig/SUITE
              echo "tests/rig/SUITE replaced by the dispatch input:"; cat tests/rig/SUITE
          fi
        env:
          SUITE_INPUT: ${{ inputs.suite }}
"""


REBOOT_STEP = """      - name: Reboot, if the step before asked for it
        run: |
          set -eu
          [ -f /var/lib/dmz-rig/c3-go ] || exit 0
          rm -f /var/lib/dmz-rig/c3-go
          echo "rebooting in 5 s"
          systemd-run --on-active=5s --unit=rig-c3-reboot systemctl reboot
          sleep 120
"""


BOOT_REBOOT_STEP = REBOOT_STEP.replace("c3-go", "boot-go").replace("rig-c3-reboot", "rig-boot-reboot")     # phase Z: its own go file and unit name, so phase E's are never touched
# Phase Z measures a normal boot, not the first one after a package change: the post-update units (ConditionNeedsUpdate) run before the reboot, not in it
# (run 974: ldconfig.service took 8 s of sa-b's boot before networkd).
BOOT_REBOOT_STEP = BOOT_REBOOT_STEP.replace(
    '          echo "rebooting in 5 s"\n',
    '          systemctl start ldconfig.service systemd-update-done.service || echo "post-update units: rc=$? (the boot may run them)"\n'
    '          echo "rebooting in 5 s"\n')


def boot_chain(stories):
    """Phase Z after its barrier part (which armed hostb: probe, persistent dead-man timer, go file; the story job's last step reboots it). One job at a time per node,
    each `needs` the one before with always(): z1-verify (hostb, back from B1), then B2: z2-quiesce (hostb dark), z2-client (cli1 times the service) beside z2-arm (hosta arms and
    reboots), z2-verify (hosta), z2-revive (hostb returns). Returns (job text, the jobs the cleanups wait for). Every job is a no-op unless phase Z is selected."""
    z = "z"
    jobs = [("z1-verify", "hostb", 45, [f"{z}-hostb"], "python3 tests/rig/suite.py boot-verify --case b1 --node hostb", "Z B1 - the standby's boot milestones", ""),
            ("z2-quiesce", "hostb", 15, ["z1-verify"], "python3 tests/rig/suite.py boot-quiesce --node hostb", "Z B2 - the peer goes dark", ""),
            ("z2-client", "cli1", 25, ["z2-quiesce"], "python3 tests/rig/suite.py boot-client --node cli1", "Z B2 - a LAN client times the service", ""),
            ("z2-arm", "hosta", 30, ["z2-quiesce"], "python3 tests/rig/suite.py boot-arm --case b2 --node hosta", "Z B2 - arm and reboot the primary", BOOT_REBOOT_STEP),
            ("z2-verify", "hosta", 45, ["z2-arm"], "python3 tests/rig/suite.py boot-verify --case b2 --node hosta", "Z B2 - the primary's boot milestones", ""),
            ("z2-revive", "hostb", 20, ["z2-verify", "z2-client"], "python3 tests/rig/suite.py boot-revive --node hostb", "Z B2 - the peer returns", "")]
    return "".join(job(n, node, m, needs, cmd, title, post=post) for n, node, m, needs, cmd, title, post in jobs), ["z2-revive"]


BUILD_STEP = f"""      - name: Build dmzd (impl dmzd)
        if: {DMZD_IF}
        run: |
          set -eu
          ref="${{DMZD_REF:-$GITHUB_SHA}}"
          rest=$(printf '%s#' "$ref" | tr -d 'A-Za-z0-9._/-')
          [ "$rest" = "#" ] || {{ echo "the dmzd_ref input has characters that are not allowed (letters, digits and . _ / - only)"; exit 1; }}
          mkdir -p {DMZD_STATE}
          cd src
          python3 tests/rig/dmzd_build.py build --ref "$ref" --out {DMZD_STATE}/dmzd.tgz || {{ echo "::error::the dmzd build failed: the run stops here"; exit 1; }}
          python3 tests/rig/dmzd_build.py fetch --url file://{DMZD_STATE}/dmzd.tgz --out {DMZD_STATE}/dmzd
        env:
          DMZD_REF: ${{{{ inputs.dmzd_ref }}}}
          DMZD_REPO: ${{{{ vars.DMZD_REPO }}}}
          DMZD_GO_VERSION: ${{{{ vars.DMZD_GO_VERSION }}}}
          DMZD_CLONE_TOKEN: ${{{{ secrets.DMZD_CLONE_TOKEN }}}}
"""

FETCH_DMZD_STEP = f"""      - name: Fetch dmzd from the coordinator (impl dmzd)
        if: {DMZD_IF}
        run: |
          set -eu
          mkdir -p {DMZD_STATE}
          cd src && python3 tests/rig/dmzd_build.py fetch --url http://{COORD_ADDR}:8081/dmzd.tgz --out {DMZD_STATE}/dmzd
"""


# A story job never starts on a configured node: every phase's cleanup rolls back. Phase G reboots its masters (REBOOTING) without a cleanup, so the next
# run found hosta and sa-a still running the mesh: X 899 lost hosta at its first step, W 900's first pivot ran the old configuration's dhcpcd (Q-HA-35).
# Before the fetch, a story job rolls such a node back with the rollback script the earlier run left. Cleanup and boot-verify jobs never do (Z, E verify a configured node).
LEFTOVER_STEP = f"""      - name: Roll back a configuration an earlier run left
        run: |
          if [ -f /etc/dmz/gateway.yml ] && [ -x {DMZD_STATE}/rollback.sh ]; then
              echo "dmzd is still configured here by an earlier run (phase G reboots its masters without a cleanup): rolling back before this phase"
              {DMZD_STATE}/rollback.sh || echo "::warning::the leftover rollback failed"
              sleep 5
          fi
"""


def job(name, node, minutes, needs, cmd, title, post="", build=False):
    s = f"  {name}:\n    runs-on: {rigprofile.label(node, PROFILE)}\n    timeout-minutes: {minutes}\n"
    if needs:
        s += "    needs: [" + ", ".join(needs) + "]\n    if: ${{ always() }}\n"
    story = " suite.py story " in f" {cmd} ".replace("tests/rig/", "")
    s += "    steps:\n" + FETCH + (LEFTOVER_STEP if story else "") + (BUILD_STEP if build else FETCH_DMZD_STEP)
    s += f"      - name: {title}\n        run: cd src && {cmd}\n        env:\n          DMZ_IMPL: ${{{{ inputs.impl }}}}\n          DMZ_RIG_HE: ${{{{ vars.DMZ_RIG_HE || secrets.DMZ_RIG_HE }}}}\n          DMZ_RIG_HE_SA: ${{{{ vars.DMZ_RIG_HE_SA || secrets.DMZ_RIG_HE_SA }}}}\n          DMZ_RIG_HE_UPDATE_KEY: ${{{{ secrets.DMZ_RIG_HE_UPDATE_KEY }}}}\n          DMZ_RIG_HE_SA_UPDATE_KEY: ${{{{ secrets.DMZ_RIG_HE_SA_UPDATE_KEY }}}}\n" + (f"          DMZ_RIG_PROFILE: {PROFILE}\n" if PROFILE else "") + post
    return s


def build():
    out = HEAD
    phases = PHASES
    if PROFILE:
        phases = SINGLE_PHASES if PROFILE == "single" else SA_PHASES
        out = out.replace("name: rig-suite", f"name: rig-{PROFILE}-suite")
        if PROFILE != "single":
            out = out.replace("group: rig\n", f"group: rig-{PROFILE}\n")      # the single lane keeps group `rig`: hostc and cli2 are rig-2's, so Forgejo itself queues it behind any rig-1/rig-2 run
        if PROFILE == "single":
            out = out.replace('        default: ""\n      impl:', '        default: "phases: T"\n      impl:', 1)
            out = out.replace("# The rig suite (", "# THE SINGLE-NODE LANE (phases T and U, docs/ci/RIG-NETWORK.md; owner 2026-11-13): rig-2 (hostc the DUT, cli2 the LAN client) coordinated by clic (the coordinator and the\n"
                              "# WAN-side simulator, the role cliw). T: the management API and Terraform from the LAN; U: VLAN 20 on ens19. Concurrency group `rig` (hostc and cli2 are rig-2's, so it is\n"
                              "# queued behind every rig-1/rig-2 run, and the other way round). Phases A..N of rig-suite.yml use cliw as coordinator because they need hosta too. The rig suite (", 1)
        else:
            out = out.replace('        default: ""\n      impl:', '        default: "phases: W; he: off"\n      impl:', 1)
            out = out.replace("# The rig suite (", f"# THE {PROFILE.upper()} RIG (shared-ha, phases W, S, L and N; the roles hosta, hostb, cli1, cliw run on sa-a, sa-b, sa-cli, sa-isp). The rig suite (", 1)
    out += job("coord", "cliw", COORD_MINUTES, [], "python3 tests/rig/suite.py coord-start", "Start the coordinator and the services", build=True)
    prev = ["coord"]
    for ph, nodes, minutes in phases:
        stories = []
        for n in nodes:
            name = f"{ph.lower()}-{n}"
            out += job(name, n, minutes, prev, f"python3 tests/rig/suite.py story --phase {ph} --node {n}", f"Phase {ph} - {n}",
                       post=BOOT_REBOOT_STEP if (ph, n) in BOOT_REBOOTS else "")
            stories.append(name)
        waits = stories
        if ph == "Z":
            text, waits = boot_chain(stories)
            out += text
        cleans = []
        for n in nodes:
            name = f"{ph.lower()}-clean-{n}"
            out += job(name, n, 20, waits, f"python3 tests/rig/suite.py cleanup --phase {ph} --node {n}", f"Phase {ph} - clean up {n}")
            cleans.append(name)
        prev = cleans
    if PROFILE:
        out += job("stop", "cliw", 10, prev, "python3 tests/rig/suite.py coord-stop", "Stop the coordinator")
        return out.replace(MAIN_COORD_ADDR, COORD_ADDR)     # FETCH_DMZD_STEP was formatted with the main rig's address at import
    # A8: the dead-man timer proven on a real network loss (hostb is idle; phase D in tests/rig/SUITE)
    out += job("d-break", "hostb", 15, prev, "python3 tests/rig/suite.py a8-break --node hostb", "A8 - cut hostb off the network")
    out += job("d-verify", "hostb", 15, ["d-break"], "python3 tests/rig/suite.py a8-verify --node hostb", "A8 - check how hostb came back")
    # C3: an applied firewall reboots (phase E in tests/rig/SUITE; `c3: normal|broken` picks the scenario). The verify job
    # starts when hostb's runner is back; the reboot job itself ends with the reboot and shows as failed (by design).
    out += job("e-peek", "hostb", 10, ["d-verify"], "python3 tests/rig/suite.py c3-peek --node hostb", "C3 - what earlier C3 runs left on hostb (read only)")
    out += job("e-reboot", "hostb", 30, ["e-peek"], "python3 tests/rig/suite.py c3-reboot --node hostb", "C3 - apply, record, arm the persistent timer", post=REBOOT_STEP)
    out += job("e-probe", "cli1", 25, ["e-peek"], "python3 tests/rig/suite.py c3-probe --node cli1", "C3 - an irtt stream behind hostb across its reboot")
    out += job("e-verify", "hostb", 40, ["e-reboot"], "python3 tests/rig/suite.py c3-verify --node hostb", "C3 - check how hostb came back")
    out += job("e-client", "cli1", 15, ["e-verify", "e-probe"], "python3 tests/rig/suite.py c3-client --node cli1", "C3 - a LAN client behind hostb")
    out += job("e-finish", "hostb", 20, ["e-client"], "python3 tests/rig/suite.py c3-finish --node hostb", "C3 - roll hostb back")
    out += job("stop", "cliw", 10, ["e-finish"], "python3 tests/rig/suite.py coord-stop", "Stop the coordinator")
    return out


def build_xrig():
    """rig-xrig-suite.yml: phase X on the cross-rig profile (hosta, hostb, cli1 = sa-a, sa-b, sa-cli; hostc, cli2, cliw of the main rig). The coordinator is
    the main rig's cliw, which every node reaches (the two client nets are routed). The concurrency group is `rig` (the main rig's nodes are in use);
    the sa rig's own group (rig-sa) is a different one, so the owner must not dispatch rig-sa-suite or any sa job while this runs."""
    global PROFILE
    PROFILE = "xrig"
    try:
        out = HEAD.replace("name: rig-suite", "name: rig-xrig-suite")
        out = out.replace('        default: ""\n      impl:', '        default: "phases: X"\n      impl:', 1)
        out = out.replace("# The rig suite (", "# THE CROSS-RIG SUITE (phase X only: the shared-ha rig's sa-a, sa-b, sa-cli as the roles hosta, hostb, cli1, and the main rig's hostc, cli2, cliw;\n"
                          "# WireGuard site-to-site and a road warrior with HA; it reconfigures hosts on BOTH rigs and must not run beside any other rig run). The rig suite (", 1)
        out += job("coord", "cliw", COORD_MINUTES, [], "python3 tests/rig/suite.py coord-start", "Start the coordinator and the services", build=True)
        prev = ["coord"]
        for ph, nodes, minutes in XRIG_PHASES:
            stories = []
            for n in nodes:
                name = f"{ph.lower()}-{n}"
                out += job(name, n, minutes, prev, f"python3 tests/rig/suite.py story --phase {ph} --node {n}", f"Phase {ph} - {n}")
                stories.append(name)
            cleans = []
            for n in nodes:
                name = f"{ph.lower()}-clean-{n}"
                out += job(name, n, 20, stories, f"python3 tests/rig/suite.py cleanup --phase {ph} --node {n}", f"Phase {ph} - clean up {n}")
                cleans.append(name)
            prev = cleans
        out += job("stop", "cliw", 10, prev, "python3 tests/rig/suite.py coord-stop", "Stop the coordinator")
        return out
    finally:
        PROFILE = ""


def build_mesh():
    """rig-mesh-suite.yml: phase M on the mesh profile (rig-1, rig-2 and rig-sa in one run; the coordinator is cliw). The concurrency group is `rig`:
    the run reconfigures hosts on all three rigs, so nothing else may run while it does (the owner dispatches it)."""
    global PROFILE
    PROFILE = "mesh"
    try:
        out = HEAD.replace("name: rig-suite", "name: rig-mesh-suite")
        out = out.replace('        default: ""\n      impl:', '        default: "phases: M"\n      impl:', 1)
        out = out.replace("# The rig suite (", "# THE INTEGRATION MESH (phase M): rig-1 (vip-ha, HE tunnel 1), rig-2 (single) and rig-sa (shared-ha, HE tunnel 2, lease 10.77.9.170 from\n"
                          "# sa-isp) in one WireGuard mesh with the clients on each LAN; it reconfigures hosts on all three rigs. The rig suite (", 1)
        out += job("coord", "cliw", COORD_MINUTES, [], "python3 tests/rig/suite.py coord-start", "Start the coordinator and the services", build=True)
        out = out.replace('DMZ_RIG_PROFILE: xrig', 'DMZ_RIG_PROFILE: mesh')
        prev = ["coord"]
        for ph, nodes, minutes in MESH_PHASES:
            stories = []
            for n in nodes:
                name = f"{ph.lower()}-{n}"
                out += job(name, n, minutes, prev, f"python3 tests/rig/suite.py story --phase {ph} --node {n}", f"Phase {ph} - {n}")
                stories.append(name)
            cleans = []
            for n in nodes:
                name = f"{ph.lower()}-clean-{n}"
                out += job(name, n, 20, stories, f"python3 tests/rig/suite.py cleanup --phase {ph} --node {n}", f"Phase {ph} - clean up {n}")
                cleans.append(name)
            prev = cleans
        out += job("stop", "cliw", 10, prev, "python3 tests/rig/suite.py coord-stop", "Stop the coordinator")
        return out
    finally:
        PROFILE = ""


def build_failover():
    """rig-failover-suite.yml: phase F (manual failover) then phase G (violent failover) on the mesh profile, with the iperf3 traffic between the three
    clients. Each phase sets the mesh up, runs its traffic and failover, then rolls back before the next phase. Concurrency group `rig`."""
    global PROFILE
    PROFILE = "mesh"
    try:
        out = HEAD.replace("name: rig-suite", "name: rig-failover-suite")
        out = out.replace('        default: ""\n      impl:', '        default: "phases: F G"\n      impl:', 1)
        out = out.replace("# The rig suite (", "# THE FAILOVER SUITE (phases F and G): the integration mesh under iperf3 traffic between the three clients, with a manual failover (F) and then a\n"
                          "# violent one (G: kill -9 of dmzd and a forced reboot of each master). It reconfigures hosts on all three rigs. The rig suite (", 1)
        out += job("coord", "cliw", COORD_MINUTES, [], "python3 tests/rig/suite.py coord-start", "Start the coordinator and the services", build=True)
        out = out.replace('DMZ_RIG_PROFILE: xrig', 'DMZ_RIG_PROFILE: mesh')
        prev = ["coord"]
        for ph, nodes, minutes in FAILOVER_PHASES:
            stories = []
            for n in nodes:
                name = f"{ph.lower()}-{n}"
                out += job(name, n, minutes, prev, f"python3 tests/rig/suite.py story --phase {ph} --node {n}", f"Phase {ph} - {n}")
                stories.append(name)
            # each node's cleanup waits for its own story only: a node that reboots in this phase never reports its story job, and a cleanup that
            # waited for every story would never start (runs 74, 77, 79)
            cleans = []
            for n in nodes:
                # the rebooting masters get no cleanup job: their runners restart with the reboot, and a cleanup queued on one never started (runs 74,
                # 77, 79, 82). The violent phase is the last one, so the mesh stays applied on those two nodes until the next run applies it again.
                if n in REBOOTING.get(ph, set()):
                    continue
                name = f"{ph.lower()}-clean-{n}"
                out += job(name, n, 20, [f"{ph.lower()}-{n}"], f"python3 tests/rig/suite.py cleanup --phase {ph} --node {n}", f"Phase {ph} - clean up {n}")
                cleans.append(name)
            prev = cleans
        out += job("stop", "cliw", 10, prev, "python3 tests/rig/suite.py coord-stop", "Stop the coordinator")
        return out
    finally:
        PROFILE = ""


def build_perf():
    """rig-perf-suite.yml: the standard performance test, phase P (tunnel accounting on) then phase Q (off), each with its setup, three-way iperf3
    load for seven minutes and cleanup. No reboots, so each cleanup waits for its own story. Concurrency group `rig`."""
    global PROFILE
    PROFILE = "mesh"
    try:
        out = HEAD.replace("name: rig-suite", "name: rig-perf-suite")
        out = out.replace('        default: ""\n      impl:', '        default: "phases: P Q"\n      impl:', 1)
        out = out.replace("# The rig suite (", "# THE PERFORMANCE TEST (phases P and Q, docs/ci/PERFORMANCE_TEST.md): the mesh with a three-way client-to-client iperf3 load for seven\n"
                          "# minutes, once with the tunnels' accounting on (P) and once off (Q). It reconfigures hosts on all three rigs. The rig suite (", 1)
        out += job("coord", "cliw", COORD_MINUTES, [], "python3 tests/rig/suite.py coord-start", "Start the coordinator and the services", build=True)
        out = out.replace('DMZ_RIG_PROFILE: xrig', 'DMZ_RIG_PROFILE: mesh')
        prev = ["coord"]
        for ph, nodes, minutes in PERF_PHASES:
            stories = []
            for n in nodes:
                name = f"{ph.lower()}-{n}"
                out += job(name, n, minutes, prev, f"python3 tests/rig/suite.py story --phase {ph} --node {n}", f"Phase {ph} - {n}")
                stories.append(name)
            cleans = []
            for n in nodes:
                name = f"{ph.lower()}-clean-{n}"
                out += job(name, n, 20, [f"{ph.lower()}-{n}"], f"python3 tests/rig/suite.py cleanup --phase {ph} --node {n}", f"Phase {ph} - clean up {n}")
                cleans.append(name)
            prev = cleans
        out += job("stop", "cliw", 10, prev, "python3 tests/rig/suite.py coord-stop", "Stop the coordinator")
        return out
    finally:
        PROFILE = ""


def main():
    global PROFILE, OUT
    if "--perf" in sys.argv:
        text = build_perf()
        if "--check" in sys.argv:
            try:
                cur = open(PERF_OUT).read()
            except OSError:
                cur = ""
            print("up to date" if cur == text else "rig-perf-suite.yml is stale: run tests/rig/genwf.py --perf")
            return 0 if cur == text else 1
        with open(PERF_OUT, "w") as fh:
            fh.write(text)
        print(f"wrote {PERF_OUT}")
        return 0
    if "--failover" in sys.argv:
        text = build_failover()
        if "--check" in sys.argv:
            try:
                cur = open(FAILOVER_OUT).read()
            except OSError:
                cur = ""
            print("up to date" if cur == text else "rig-failover-suite.yml is stale: run tests/rig/genwf.py --failover")
            return 0 if cur == text else 1
        with open(FAILOVER_OUT, "w") as fh:
            fh.write(text)
        print(f"wrote {FAILOVER_OUT}")
        return 0
    if "--mesh" in sys.argv:
        text = build_mesh()
        if "--check" in sys.argv:
            try:
                cur = open(MESH_OUT).read()
            except OSError:
                cur = ""
            print("up to date" if cur == text else "rig-mesh-suite.yml is stale: run tests/rig/genwf.py --mesh")
            return 0 if cur == text else 1
        with open(MESH_OUT, "w") as fh:
            fh.write(text)
        print(f"wrote {MESH_OUT}")
        return 0
    if "--xrig" in sys.argv:
        text = build_xrig()
        if "--check" in sys.argv:
            try:
                cur = open(XRIG_OUT).read()
            except OSError:
                cur = ""
            return 0 if cur == text else 1
        os.makedirs(os.path.dirname(XRIG_OUT), exist_ok=True)
        open(XRIG_OUT, "w").write(text)
        print(f"wrote {os.path.relpath(XRIG_OUT)}")
        return 0
    if "--profile" in sys.argv:
        PROFILE = sys.argv[sys.argv.index("--profile") + 1]
        OUT = os.path.join(HERE, "..", "..", ".forgejo", "workflows", f"rig-{PROFILE}-suite.yml")
        rigprofile.PROFILE = PROFILE
        globals()["COORD_ADDR"] = rigprofile.load_net(PROFILE)["nodes"]["cliw"]["ens18"].split("/")[0]
    text = build()
    if "--check" in sys.argv:
        try:
            cur = open(OUT).read()
        except OSError:
            cur = ""
        return 0 if cur == text else 1
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    open(OUT, "w").write(text)
    print(f"wrote {os.path.relpath(OUT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
