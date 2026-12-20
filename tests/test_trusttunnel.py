import unittest

from config_builder import build_config
from node_builder import NODE_FORM_SCHEMA, NODE_TYPES, build_manual_node
from normalizer import normalize_proxy, validate_proxy_fields


class TrustTunnelSupportTest(unittest.TestCase):
    def test_protocol_registered_in_node_builder_and_schema(self):
        self.assertIn("trusttunnel", NODE_TYPES)
        self.assertIn("trusttunnel", NODE_FORM_SCHEMA)
        keys = {field["key"] for field in NODE_FORM_SCHEMA["trusttunnel"]}
        for expected in (
            "node_name",
            "node_server",
            "node_port",
            "node_udp",
            "trusttunnel_username",
            "trusttunnel_password",
            "trusttunnel_sni",
            "trusttunnel_fp",
            "trusttunnel_skip_cert_verify",
            "trusttunnel_name_cert_verify",
            "trusttunnel_quic",
            "trusttunnel_alpn",
            "trusttunnel_congestion",
            "trusttunnel_bbr_profile",
            "trusttunnel_health_check",
            "trusttunnel_max_connections",
            "trusttunnel_min_streams",
            "trusttunnel_max_streams",
            "trusttunnel_ip_version",
        ):
            self.assertIn(expected, keys)

    def test_build_manual_node_h2_and_quic_modes(self):
        h2_node = build_manual_node(
            "trusttunnel",
            {
                "node_name": "TT-H2",
                "node_server": "198.51.100.10",
                "node_port": 9532,
                "node_udp": True,
                "trusttunnel_username": "demo",
                "trusttunnel_password": "secret",
                "trusttunnel_sni": "www.bing.com",
                "trusttunnel_skip_cert_verify": True,
                "trusttunnel_fp": "chrome",
                "trusttunnel_quic": False,
                "trusttunnel_alpn": "h2",
                "trusttunnel_max_connections": 8,
                "trusttunnel_min_streams": 5,
            },
        )
        self.assertEqual("trusttunnel", h2_node["type"])
        self.assertEqual("demo", h2_node["username"])
        self.assertEqual("secret", h2_node["password"])
        self.assertEqual(["h2"], h2_node["alpn"])
        self.assertTrue(h2_node["udp"])
        self.assertTrue(h2_node["health-check"])
        self.assertTrue(h2_node["skip-cert-verify"])
        self.assertEqual("chrome", h2_node["client-fingerprint"])
        self.assertNotIn("quic", h2_node)
        self.assertEqual(8, h2_node["max-connections"])
        self.assertEqual(5, h2_node["min-streams"])
        self.assertEqual([], validate_proxy_fields(h2_node))

        quic_node = build_manual_node(
            "trusttunnel",
            {
                "node_name": "TT-H3",
                "node_server": "198.51.100.10",
                "node_port": 9532,
                "node_udp": True,
                "trusttunnel_username": "demo",
                "trusttunnel_password": "secret",
                "trusttunnel_sni": "www.bing.com",
                "trusttunnel_skip_cert_verify": True,
                "trusttunnel_fp": "chrome",
                "trusttunnel_quic": True,
                "trusttunnel_alpn": "h3",
                "trusttunnel_congestion": "bbr",
                "trusttunnel_bbr_profile": "standard",
                "trusttunnel_max_streams": 0,
            },
        )
        self.assertTrue(quic_node["quic"])
        self.assertEqual(["h3"], quic_node["alpn"])
        self.assertEqual("bbr", quic_node["congestion-controller"])
        self.assertEqual("standard", quic_node["bbr-profile"])
        self.assertEqual(0, quic_node["max-streams"])
        self.assertEqual([], validate_proxy_fields(quic_node))

    def test_build_manual_node_rejects_invalid_combinations(self):
        base = {
            "node_name": "TT",
            "node_server": "198.51.100.10",
            "node_port": 9532,
            "trusttunnel_username": "demo",
            "trusttunnel_password": "secret",
        }
        with self.assertRaises(ValueError):
            build_manual_node("trusttunnel", {**base, "trusttunnel_username": ""})
        with self.assertRaises(ValueError):
            build_manual_node("trusttunnel", {**base, "trusttunnel_quic": True, "trusttunnel_alpn": "h2"})
        with self.assertRaises(ValueError):
            build_manual_node(
                "trusttunnel",
                {
                    **base,
                    "trusttunnel_max_connections": 4,
                    "trusttunnel_max_streams": 2,
                },
            )

    def test_normalizer_validates_required_and_constraints(self):
        missing = validate_proxy_fields(
            {"name": "tt", "type": "trusttunnel", "server": "198.51.100.10", "port": 9532}
        )
        self.assertTrue(any("username" in msg and "password" in msg for msg in missing), missing)

        bad_quic = validate_proxy_fields(
            {
                "name": "tt",
                "type": "trusttunnel",
                "server": "198.51.100.10",
                "port": 9532,
                "username": "u",
                "password": "p",
                "quic": True,
                "alpn": ["h2"],
            }
        )
        self.assertTrue(any("h3" in msg for msg in bad_quic), bad_quic)

        conflict = validate_proxy_fields(
            {
                "name": "tt",
                "type": "trusttunnel",
                "server": "198.51.100.10",
                "port": 9532,
                "username": "u",
                "password": "p",
                "max-streams": 4,
                "max-connections": 8,
            }
        )
        self.assertTrue(any("互斥" in msg for msg in conflict), conflict)

        res = normalize_proxy(
            {
                "name": "tt-h3",
                "type": "trusttunnel",
                "server": "198.51.100.10",
                "port": "9532",
                "username": "u",
                "password": "p",
                "quic": True,
                "alpn": ["h3"],
                "congestion-controller": "bbr",
            }
        )
        self.assertEqual([], res.errors)
        self.assertEqual(9532, res.proxy["port"])
        self.assertEqual("bbr", res.proxy["congestion-controller"])

    def test_build_config_exports_trusttunnel_nodes(self):
        proxies = [
            {
                "name": "TT-H3",
                "type": "trusttunnel",
                "server": "198.51.100.10",
                "port": 9532,
                "username": "u",
                "password": "p",
                "udp": True,
                "sni": "www.bing.com",
                "skip-cert-verify": True,
                "client-fingerprint": "chrome",
                "quic": True,
                "alpn": ["h3"],
                "congestion-controller": "bbr",
            },
            {
                "name": "TT-H2",
                "type": "trusttunnel",
                "server": "198.51.100.10",
                "port": 9532,
                "username": "u",
                "password": "p",
                "udp": True,
                "sni": "www.bing.com",
                "skip-cert-verify": True,
                "client-fingerprint": "chrome",
                "alpn": ["h2"],
            },
        ]
        config = build_config(proxies, {})
        exported = {p["name"]: p for p in config["proxies"]}
        self.assertEqual("trusttunnel", exported["TT-H3"]["type"])
        self.assertTrue(exported["TT-H3"]["quic"])
        self.assertEqual(["h3"], exported["TT-H3"]["alpn"])
        self.assertEqual(["h2"], exported["TT-H2"]["alpn"])


if __name__ == "__main__":
    unittest.main()
