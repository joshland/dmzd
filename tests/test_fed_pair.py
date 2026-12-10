# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/fed_pair.py and .forgejo/workflows/rig-fed-pair.yml (docs/dev/FEDORA-PLAN.md stage 3): the pair document of each node, and the shape of
the workflow (dispatch only, group fed, the steps in order with `needs:` as the barriers, every step it names exists, the client only probes)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tests", "rig"))

import fed_pair as P  # noqa: E402

WF = os.path.join(ROOT, ".forgejo", "workflows", "rig-fed-pair.yml")
FACTS = {"1a": {"macs": {"wan": "bc:24:11:87:f1:03", "lan": "bc:24:11:31:42:cf"}, "address": "10.77.9.172/24", "gateway": "10.77.9.1", "dns": ["10.77.9.1"]},
         "1b": {"macs": {"wan": "bc:24:11:00:00:18", "lan": "bc:24:11:00:00:19"}, "address": "10.77.9.171/24", "gateway": "10.77.9.1", "dns": ["10.77.9.1"]}}


def docs():
    saved = P.F.nic_mac
    P.F.nic_mac = lambda nic: "bc:24:11:71:86:fd" if nic == "ens20" else "bc:24:11:00:00:20"
    try:
        return {n: P.pair_config(FACTS[n[-2:]], n) for n in ("fed-1a", "fed-1b")}
    finally:
        P.F.nic_mac = saved


class Document(unittest.TestCase):
    def test_one_primary_one_secondary_on_one_vrid_and_the_same_vips(self):
        d = docs()
        a, b = d["fed-1a"]["ha"], d["fed-1b"]["ha"]
        self.assertEqual((a["role"], b["role"]), ("primary", "secondary"))
        self.assertEqual(a["vip"], b["vip"])
        self.assertEqual(a["vip"], {"wan": "10.77.9.174/24", "lan": "192.168.93.1/24"})
        self.assertEqual((a["vrid"], b["vrid"]), (93, 93))

    def test_each_peer_is_the_other_nodes_ha_address(self):
        d = docs()
        a, b = d["fed-1a"]["ha"], d["fed-1b"]["ha"]
        self.assertEqual(a["peer"], b["interface"]["address"].split("/")[0])
        self.assertEqual(b["peer"], a["interface"]["address"].split("/")[0])
        self.assertEqual(a["interface"]["name"], "ens20")

    def test_own_lan_and_wan_addresses_never_the_vips(self):
        d = docs()
        lans = {n: c["lan"]["address"] for n, c in d.items()}
        self.assertEqual(lans, {"fed-1a": "192.168.93.2/24", "fed-1b": "192.168.93.3/24"})
        for n, c in d.items():
            self.assertNotEqual(c["wan"]["address"].split("/")[0], P.WAN_VIP, n)
            self.assertEqual(c["hostname"], "rig-" + n)

    def test_the_wan_vip_is_outside_the_other_rigs_addresses(self):
        # rig-sa .160-.170 (its VIP is .170), rig-fedora's nodes .171-.173 and .180 (docs/ci/RIG-NETWORK.md, tests/rig/sa/network.json)
        last = int(P.WAN_VIP.rsplit(".", 1)[1])
        self.assertNotIn(last, list(range(160, 174)) + [180])

    def test_the_documents_validate_on_the_models_own_rules(self):
        if not os.environ.get("FED_STAGE_GO"):
            self.skipTest("set FED_STAGE_GO=1 to run dmzctl validate on the pair documents (needs go)")
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, "dmzctl")
            subprocess.run(["go", "build", "-o", exe, "./cmd/dmzctl"], cwd=ROOT, check=True)
            for n, c in docs().items():
                p = os.path.join(tmp, n + ".yml")
                open(p, "w").write(json.dumps(c))
                r = subprocess.run([exe, "-c", p, "validate", p], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{n}: {r.stdout}{r.stderr}")


class Workflow(unittest.TestCase):
    def setUp(self):
        with open(WF) as fh:
            self.wf = yaml.safe_load(fh)
        self.jobs = self.wf["jobs"]

    def test_dispatch_only_group_fed(self):
        on = self.wf.get("on", self.wf.get(True))
        self.assertEqual(list(on), ["workflow_dispatch"])
        self.assertEqual(self.wf["concurrency"]["group"], "fed")

    def test_every_step_it_runs_exists_on_the_right_nodes(self):
        for name, job in self.jobs.items():
            run = " ".join(s.get("run", "") for s in job["steps"])
            if "fed_pair.py" not in run:
                continue
            step = run.split("fed_pair.py", 1)[1].split()[0]
            self.assertIn(step, P.STEPS, name)
            node = job["env"]["FED_NODE"]
            self.assertEqual(job["runs-on"], "rig-" + node, name)
            if node == "fed-cli":
                self.assertIn(step, ("check", "failover"), name)

    def test_steps_wait_for_both_firewalls(self):
        order = ["prep", "pair", "check", "failover", "finish"]
        for i, step in enumerate(order[1:], 1):
            for node in ("1a", "1b"):
                needs = self.jobs[f"{step}-{node}"].get("needs", [])
                self.assertEqual(sorted(needs), sorted(f"{order[i - 1]}-{n}" for n in ("1a", "1b")), f"{step}-{node}")

    def test_finish_always_runs(self):
        for node in ("1a", "1b"):
            self.assertIn("always()", self.jobs[f"finish-{node}"]["if"])

    def test_plain_steps_no_actions(self):
        for name, job in self.jobs.items():
            for s in job["steps"]:
                self.assertNotIn("uses", s, name)


if __name__ == "__main__":
    unittest.main()


class Probe(unittest.TestCase):
    def test_counts_use_what_ping_sent(self):
        text = "".join(f"[1.0] 64 bytes from 192.168.93.1: icmp_seq={i} ttl=64 time=0.3 ms\n" for i in range(1, 275))
        text += "--- 192.168.93.1 ping statistics ---\n285 packets transmitted, 274 received, 3.8% packet loss, time 56800ms\n"
        seqs, sent = P.probe_counts(text)
        self.assertEqual((len(seqs), sent), (274, 285))

    def test_a_trailing_and_a_leading_outage_count(self):
        self.assertEqual(P.probe_gaps([3, 4, 5, 9, 10], 20), [2, 3, 10])
        self.assertEqual(P.probe_gaps([], 50), [50])
        self.assertEqual(P.probe_gaps([1, 2, 3], 3), [])


class Features(unittest.TestCase):
    def test_the_workflow_input_turns_dhcp_on_and_the_pool_misses_the_clients_test_address(self):
        with mock.patch.dict(os.environ, {"FED_PAIR_FEATURES": "dhcp"}):
            both = docs()
        for d in both.values():
            self.assertTrue(d["lan"]["dhcp"]["enabled"])
            lo, hi = (int(a.rsplit(".", 1)[1]) for a in d["lan"]["dhcp"]["range"].split(" - "))
            self.assertFalse(lo <= int(P.CLI_ADDR.split("/")[0].rsplit(".", 1)[1]) <= hi)
        with mock.patch.dict(os.environ, {"FED_PAIR_FEATURES": ""}):
            self.assertFalse(docs()["fed-1a"]["lan"]["dhcp"]["enabled"])
