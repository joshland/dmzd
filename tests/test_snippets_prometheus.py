# SPDX-License-Identifier: GPL-2.0-only
"""The Prometheus-side snippets in docs/snippets (prometheus-scrape-*.yml) are not dmzd configuration, so the Go validator does not read them.
This keeps them honest: they parse, every job uses the paths, scheme, token and TLS name of the shipped job in contrib/observability (R-API-15),
the targets are LAN addresses with the listen port of metrics-api.yml, and the pair file uses the pair CA (R-API-18) for both nodes."""
import ipaddress
import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
SNIP = ROOT / "docs" / "snippets"
CONTRIB = ROOT / "contrib" / "observability" / "prometheus"


def load(p):
    return yaml.safe_load(p.read_text())


class PrometheusSnippets(unittest.TestCase):
    def setUp(self):
        self.shipped = {j["job_name"]: j for j in load(CONTRIB / "dmzd.yml")["scrape_configs"]}
        api = load(SNIP / "metrics-api.yml")["api"]["listen"]
        self.port = api.rsplit(":", 1)[1]

    def check(self, name, ca):
        doc = load(SNIP / name)
        jobs = doc["scrape_configs"]
        self.assertTrue(jobs)
        targets = []
        for j in jobs:
            ref = self.shipped.get(j["job_name"])
            self.assertIsNotNone(ref, f"{name}: job {j['job_name']} is not a shipped job")
            for k in ("scheme", "metrics_path"):
                self.assertEqual(j[k], ref[k], f"{name}: {j['job_name']}.{k}")
            self.assertEqual(j["authorization"]["type"], "Bearer")
            self.assertEqual(j["authorization"]["credentials_file"], ref["authorization"]["credentials_file"])
            self.assertEqual(j["tls_config"], {"ca_file": ca, "server_name": "dmzd"})
            for sc in j["static_configs"]:
                targets += sc["targets"]
        for t in targets:
            host, port = t.rsplit(":", 1)
            self.assertTrue(ipaddress.ip_address(host).is_private, t)
            self.assertEqual(port, self.port, t)
        self.assertEqual(doc["rule_files"], load(CONTRIB / "dmzd.yml")["rule_files"])
        return targets

    def test_node_snippet_matches_the_shipped_job_RAPI15(self):
        self.assertEqual(set(self.check("prometheus-scrape-node.yml", "/etc/prometheus/dmzd-api.crt")), {"10.10.0.1:8443"})

    def test_pair_snippet_scrapes_both_nodes_with_the_pair_ca_RAPI18(self):
        self.assertEqual(set(self.check("prometheus-scrape-pair.yml", "/etc/prometheus/dmz-pair-ca.pem")), {"10.10.0.2:8443", "10.10.0.3:8443"})


if __name__ == "__main__":
    unittest.main()
