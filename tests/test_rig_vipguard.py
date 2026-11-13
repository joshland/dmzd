"""R-HA-33, R-HA-25, R-HA-30, Q-HA-14 (phase N, N12.* and N13.*): the blocks are there, on the pair, and the pure judges say what the blocks assert."""
import json
import os
import sys
import unittest

RIG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rig")
sys.path.insert(0, RIG)


class VipGuardBlocks(unittest.TestCase):
    def test_blocks(self):
        import suite_n
        names = [b.name for b in suite_n.blocks(sa=False)]
        want = ["n12-guard", "n12-flap", "n12-check", "n12-end", "n13-on", "n13-probe", "n13-end"]
        i = names.index("n12-guard")
        self.assertEqual(names[i:i + len(want)], want)
        for b in suite_n.blocks(sa=False):
            if b.name.startswith("n12-") or b.name in ("n13-on", "n13-end"):
                self.assertEqual(set(b.funcs), {"hosta", "hostb"}, b.name)
            if b.name == "n13-probe":
                self.assertEqual(set(b.funcs), {"cli1"})

    def test_role_changes(self):
        import suite_n

        def line(f, t):
            return json.dumps({"ts": 1, "src": "ha", "ev": "role", "from": f, "to": t, "cause": "vrrp"})
        text = "\n".join([line("none", "BACKUP"), line("BACKUP", "MASTER"), line("MASTER", "BACKUP"), line("BACKUP", "FAULT"), "garbage", ""])
        self.assertEqual(suite_n.role_changes(text), 2)       # BACKUP to FAULT is not a change of the active role
        self.assertEqual(suite_n.role_changes(""), 0)
        self.assertEqual(suite_n.role_changes(None), 0)

    def test_damp_path_and_offers(self):
        import suite_n
        doc = {"damping": {"paths": [{"path": "ha_link", "flapping": True}]}}
        self.assertEqual(suite_n.damp_path(doc, "ha_link"), {"path": "ha_link", "flapping": True})
        self.assertIsNone(suite_n.damp_path(doc, "peer_lan"))
        self.assertIsNone(suite_n.damp_path({}, "ha_link"))
        self.assertTrue(suite_n.kea_offers(["192.168.17.2", "192.168.17.2", ""])[0])
        self.assertFalse(suite_n.kea_offers(["192.168.17.2", "192.168.17.3"])[0])
        self.assertFalse(suite_n.kea_offers([])[0])

    def test_config_names_the_key(self):
        import suite_n
        base = {"ha": {"enabled": True}}
        cfg = suite_n.n12_cfg(base)
        self.assertEqual(cfg["ha"]["sync_key_file"], "/etc/dmz/ha/sync.key")
        self.assertNotIn("sync_key_file", base["ha"])


if __name__ == "__main__":
    unittest.main()
