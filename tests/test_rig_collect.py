"""RIGJSON transport, fingerprints, findings ids and the log-based report. No network, no root."""
import contextlib
import io
import os
import random
import sys
import tempfile
import unittest

RIG = os.path.join(os.path.dirname(__file__), "rig")
sys.path.insert(0, RIG)
import collect_node  # noqa: E402
import report  # noqa: E402
import rigjson  # noqa: E402


def sample(node="hosta", **over):
    d = {"identity": {"node": node, "os": "Arch Linux", "os_id": "arch", "kernel": "6.1", "arch": "x86_64",
                      "machine_id_hash": "abc", "virt": "kvm", "uptime_s": 5.0, "collected_at": "t1"},
         "hardware": {"cpus": 2, "mem_mb": 2048}, "time": {"epoch": 1.0, "timedatectl": "NTPSynchronized=yes"},
         "nics": {"ens18": {"mac": "aa:bb:cc:00:00:01", "kind": "ethernet", "driver": "virtio_net",
                            "ipv4": ["10.0.0.5/24"], "carrier": "1", "state": "UP", "flags": ["UP"]}},
         "software": {"tools": {"nft": "/usr/bin/nft"}, "packages": {"nftables": "1.0"}, "python_modules": {}},
         "kernel": {"modules": {"veth": "loaded"}, "sysctl": {}, "cmdline": "ro"},
         "services": {"units": {"sshd": {"active": "active", "enabled": "enabled"}}},
         "firewall": {"nft_tables": "", "dmz_table_present": False},
         "findings": [{"level": "warn", "msg": "tool missing: dig", "id": "A5"}],
         "l2": {"heard": {"ens18": {"cli1:ens18": {"count": 3}}}}, "meta": {"run_id": "42"}}
    d.update(over)
    d["fingerprint"] = rigjson.fingerprint(d)
    return d


class Transport(unittest.TestCase):
    def test_roundtrip_with_log_prefixes(self):
        d = sample()
        d["blob"] = "".join(random.Random(1).choice("abcdef0123456789") for _ in range(20000))
        lines = rigjson.encode("hosta", d)
        self.assertGreater(len(lines), 5)
        self.assertTrue(all(len(x) < 220 for x in lines))
        text = "\n".join(f"2026-10-10T10:00:{i % 60:02d}.0000000Z {x}" for i, x in enumerate(lines))
        data, bad = rigjson.decode("noise\n" + text + "\nmore noise")["hosta"]
        self.assertEqual(data, d)
        self.assertEqual(bad, [])

    def test_damage_is_named(self):
        lines = rigjson.encode("hosta", dict(sample(), blob="x" * 5000))
        flipped = list(lines)
        head, chunk = flipped[2].rsplit("|", 1)
        flipped[2] = head + "|" + ("A" if chunk[0] != "A" else "B") + chunk[1:]
        data, bad = rigjson.decode("\n".join(flipped))["hosta"]
        self.assertIsNone(data)
        self.assertTrue(any("checksum" in b for b in bad) and any("missing lines: 3" in b for b in bad))
        data, bad = rigjson.decode("\n".join(lines[:-1]))["hosta"]
        self.assertIsNone(data)
        self.assertTrue(any("missing" in b for b in bad))
        # duplicated lines (a retried log upload) are harmless
        data, bad = rigjson.decode("\n".join(lines + lines[:2]))["hosta"]
        self.assertIsNotNone(data)

    def test_two_nodes_in_one_text(self):
        text = "\n".join(rigjson.encode("hosta", sample("hosta")) + rigjson.encode("hostb", sample("hostb")))
        got = rigjson.decode(text)
        self.assertEqual({n: v[0]["identity"]["node"] for n, v in got.items()}, {"hosta": "hosta", "hostb": "hostb"})


class Fingerprint(unittest.TestCase):
    def test_stable_over_volatile_fields(self):
        a = sample()
        b = sample()
        b["identity"].update(uptime_s=999.0, collected_at="t2")
        b["time"]["epoch"] = 2.0
        b["nics"]["ens18"]["ipv4"] = ["10.0.0.99/24"]
        b["l2"] = {"heard": {}}
        b["fingerprint"] = rigjson.fingerprint(b)
        self.assertEqual(a["fingerprint"]["id"], b["fingerprint"]["id"])

    def test_drift_names_the_section(self):
        a = sample()
        b = sample()
        b["kernel"]["modules"]["veth"] = "missing"
        b["nics"]["ens18"]["mac"] = "aa:bb:cc:00:00:09"
        b["fingerprint"] = rigjson.fingerprint(b)
        self.assertNotEqual(a["fingerprint"]["id"], b["fingerprint"]["id"])
        self.assertEqual(rigjson.drift(a["fingerprint"], b["fingerprint"]), ["kernel", "nics"])


class Findings(unittest.TestCase):
    def ctx(self, data):
        rig = {"nodes": {"hosta": {"role": "dut", "nics": {"ens18": "clients", "ens19": "isonet1"}}}}
        return {"node": "hosta", "rig": rig, "data": data, "active": True, "netplan": {}, "netcfg": {}}

    def test_container_is_flagged(self):
        d = sample()
        d["identity"]["container"] = "docker"
        got = [f for f in collect_node.findings(self.ctx(d)) if f.get("id") == "A0"]
        self.assertEqual(len(got), 1)
        self.assertIn("host-mode", got[0]["msg"])

    def test_docker0_is_ignored_but_an_active_docker_is_flagged(self):
        d = sample()
        d["services"]["units"]["docker"] = {"active": "active", "enabled": "enabled"}
        d["nics"]["docker0"] = {"mac": "02:42:00:00:00:01", "kind": "bridge", "ipv4": [], "carrier": "0"}
        got = [f for f in collect_node.findings(self.ctx(d)) if f.get("id") == "A7"]
        self.assertEqual(len(got), 1)     # the active service; the docker0 NIC is ignored (owner, 2026-10-29)
        self.assertFalse(any("unexpected NIC docker0" in f["msg"] for f in collect_node.findings(self.ctx(d))))

    def test_internal_dns_is_enforced(self):
        d = sample()
        internal = ["172.16.77.11", "172.16.77.21", "172.16.77.22"]
        c = self.ctx(d)
        c["netcfg"] = {"dns": internal}
        d["dns_dhcp"] = {"resolved": {"dns": "Global: 172.16.77.11 172.16.77.21", "fallback": "", "dropin": "x",
                                       "servers": ["172.16.77.11", "172.16.77.21"]}}
        self.assertFalse([f for f in collect_node.findings(c) if "DNS" in f["msg"] or "resolved" in f["msg"]])
        d["dns_dhcp"]["resolved"].update(servers=["172.16.77.11", "9.9.9.9"], fallback="Fallback DNS Servers: 1.1.1.1",
                                         dropin=None)
        msgs = [f["msg"] for f in collect_node.findings(c) if f.get("id") == "A2"]
        self.assertTrue(any("outside the internal set" in m and "9.9.9.9" in m for m in msgs))
        self.assertTrue(any("public fallback" in m for m in msgs))
        self.assertTrue(any("drop-in" in m for m in msgs))

    def test_ids(self):
        d = sample()
        d["time"]["timedatectl"] = ""
        d["services"]["units"]["NetworkManager"] = {"active": "active", "enabled": "enabled"}
        d["kernel"]["modules"]["wireguard"] = "missing"
        got = {(f.get("id"), f["level"]) for f in collect_node.findings(self.ctx(d))}
        self.assertIn(("A1", "fail"), got)         # ens19 missing
        self.assertIn(("A5", "fail"), got)         # module missing
        self.assertIn(("A6", "warn"), got)
        self.assertIn(("A7", "warn"), got)
        self.assertIn(("A5", "warn"), got)         # tools


class Report(unittest.TestCase):
    def render(self, *argv):
        buf = io.StringIO()
        old = sys.argv
        sys.argv = ["report.py"] + list(argv)
        try:
            with contextlib.redirect_stdout(buf):
                report.main()
        finally:
            sys.argv = old
        return buf.getvalue()

    def logs(self, drift=False):
        d = tempfile.mkdtemp()
        for node in ("hosta", "hostb"):
            data = sample(node)
            if drift and node == "hostb":
                data["kernel"]["modules"]["veth"] = "missing"
                data["fingerprint"] = rigjson.fingerprint(data)
            body = "::group::identity\n{}\n::endgroup::\n" + "\n".join(
                "2026-10-10T10:00:00.0Z " + x for x in rigjson.encode(node, data)) + "\n"
            with open(os.path.join(d, f"00-collect_{node}.log"), "w") as fh:
                fh.write(body)
        return d

    def test_report_from_logs(self):
        out = self.render(self.logs())
        self.assertIn("Nodes reported: hosta, hostb", out)
        self.assertIn("`aa:bb:cc:00:00:01`", out)
        self.assertIn("**A5** tool missing: dig", out)
        self.assertIn("## Preflight (stage 0)", out)
        self.assertIn("Run: 42", out)

    def test_damaged_and_drift(self):
        d = self.logs()
        p = os.path.join(d, "00-collect_hosta.log")
        text = open(p).read().splitlines()
        text = [x for x in text if "|2/" not in x or "RIGJSON" not in x]
        open(p, "w").write("\n".join(text))
        out = self.render(d)
        self.assertIn("result lines damaged", out)
        self.assertIn("Missing: hosta", out)
        out = self.render(self.logs(drift=True), "--compare", self.logs())
        self.assertIn("**hostb**: changed: kernel", out)
        self.assertIn("**hosta**: unchanged", out)


if __name__ == "__main__":
    unittest.main()
