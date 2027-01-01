import ipaddress
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import build_geodata as bg


ROOT = Path(__file__).resolve().parent


class ProtobufCodecTests(unittest.TestCase):
    def test_varint_round_trip(self):
        for value in (0, 1, 127, 128, 300, 16384, 2**32 - 1):
            encoded = bg.encode_varint(value)
            decoded, end = bg.decode_varint(memoryview(encoded), 0)
            self.assertEqual(decoded, value)
            self.assertEqual(end, len(encoded))

    def test_geosite_protobuf_round_trip_all_domain_types(self):
        entries = [
            ("custom_mix", [
                (bg.DOMAIN_PLAIN, "sci-hub"),
                (bg.DOMAIN_REGEX, r"^stun\.[^.]+\.[^.]+$"),
                (bg.DOMAIN_ROOT, "example.com"),
                (bg.DOMAIN_FULL, "api.example.org"),
            ]),
            ("adblockmihomo", [
                (bg.DOMAIN_ROOT, "ads.example.net"),
            ]),
        ]
        blob = bg.encode_geosite_list(entries)
        self.assertIn(b"\x08\x00\x12\x07sci-hub", blob)
        decoded = bg.decode_geosite_list(blob)
        self.assertEqual(list(decoded.keys()), ["ADBLOCKMIHOMO", "CUSTOM_MIX"])
        self.assertEqual(decoded["CUSTOM_MIX"], entries[0][1])
        self.assertEqual(decoded["ADBLOCKMIHOMO"], entries[1][1])

    def test_geoip_protobuf_round_trip_ipv4_and_ipv6(self):
        nets = [
            ipaddress.ip_network("1.1.1.0/24"),
            ipaddress.ip_network("2001:db8::/32"),
        ]
        blob = bg.encode_geoip_list([("cn_ip", nets)])
        decoded = bg.decode_geoip_list(blob)
        self.assertEqual(decoded, {"CN_IP": nets})


class RuleParserTests(unittest.TestCase):
    def test_parse_domain_text_suffix_full_and_wildcards(self):
        sample = """
        # comment
        +.example.com
        .sub.example.org
        exact.example.net
        *.mypikpak.com
        stun.*.*
        +.example.com
        """
        parsed = bg.parse_domain_text(sample)
        self.assertEqual(parsed, sorted([
            (bg.DOMAIN_ROOT, "example.com"),
            (bg.DOMAIN_REGEX, r"^.+\.sub\.example\.org$"),
            (bg.DOMAIN_FULL, "exact.example.net"),
            (bg.DOMAIN_REGEX, r"^[^.]+\.mypikpak\.com$"),
            (bg.DOMAIN_REGEX, r"^stun\.[^.]+\.[^.]+$"),
        ]))

    def test_parse_domain_yaml_payload(self):
        sample = """
        payload:
          # header comment
          - '+.0-02.net'
          - "exact.ad.test"
          - '*.track.example.com'
        """
        parsed = bg.parse_domain_yaml(sample)
        self.assertEqual(parsed, sorted([
            (bg.DOMAIN_ROOT, "0-02.net"),
            (bg.DOMAIN_FULL, "exact.ad.test"),
            (bg.DOMAIN_REGEX, r"^[^.]+\.track\.example\.com$"),
        ]))

    def test_parse_classical_rules(self):
        parsed = bg.parse_classical_rules([
            "DOMAIN,foo.example.com",
            "DOMAIN-SUFFIX,stunprotocol.org",
            "DOMAIN-KEYWORD,sci-hub",
            r"DOMAIN-REGEX,(^|[.])stun[0-9]*[.]",
        ])
        self.assertEqual(parsed, sorted([
            (bg.DOMAIN_FULL, "foo.example.com"),
            (bg.DOMAIN_ROOT, "stunprotocol.org"),
            (bg.DOMAIN_PLAIN, "sci-hub"),
            (bg.DOMAIN_REGEX, r"(^|[.])stun[0-9]*[.]"),
        ]))

    def test_parse_ipcidr_text_collapses_overlapping_networks(self):
        sample = """
        # IPv4 adjacent + overlapping
        192.0.2.0/25
        192.0.2.128/25
        192.0.2.10/32
        # IPv6
        2001:db8::/33
        2001:db8:8000::/33
        """
        parsed = bg.parse_ipcidr_text(sample)
        self.assertEqual(parsed, [
            ipaddress.ip_network("192.0.2.0/24"),
            ipaddress.ip_network("2001:db8::/32"),
        ])


class ManifestAndBuildTests(unittest.TestCase):
    def test_repository_manifest_is_valid_and_public_safe(self):
        manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
        bg.validate_manifest(manifest)
        self.assertGreaterEqual(len(manifest["geosite"]), 30)
        self.assertGreaterEqual(len(manifest["geoip"]), 5)
        for entry in (*manifest["geosite"], *manifest["geoip"]):
            if entry["type"] == "http":
                self.assertTrue(entry["url"].startswith("https://raw.githubusercontent.com/"), entry["tag"])

    def test_privacy_guard_blocks_sensitive_patterns(self):
        bad = {
            "schema_version": 1,
            "geosite": [{"tag": "x", "type": "inline", "behavior": "domain", "payload": ["+.ctcxianyu.com"]}],
            "geoip": [{"tag": "y", "type": "inline", "behavior": "ipcidr", "payload": ["1.1.1.0/24"]}],
        }
        with self.assertRaisesRegex(ValueError, "Privacy guard"):
            bg.validate_manifest(bad)

    def test_end_to_end_offline_build_and_verification(self):
        mock_manifest = {
            "schema_version": 1,
            "geosite": [
                {"tag": "adblockmihomo", "type": "http", "behavior": "domain", "format": "yaml",
                 "url": "https://example.invalid/ad.yaml"},
                {"tag": "cn_domain", "type": "http", "behavior": "domain", "format": "text",
                 "url": "https://example.invalid/cn.list"},
                {"tag": "custom_classical", "type": "inline", "behavior": "classical",
                 "payload": ["DOMAIN-KEYWORD,sci-hub", "DOMAIN-SUFFIX,stunprotocol.org"]},
            ],
            "geoip": [
                {"tag": "cn_ip", "type": "http", "behavior": "ipcidr", "format": "text",
                 "url": "https://example.invalid/cn-ip.list"},
            ],
        }
        mock_responses = {
            "https://example.invalid/ad.yaml": "payload:\n  - '+.ads.test'\n  - 'track.test'\n",
            "https://example.invalid/cn.list": "+.cn\nexample.cn\n",
            "https://example.invalid/cn-ip.list": "1.2.3.0/25\n1.2.3.128/25\n2400:3200::/32\n",
        }
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest_path = tmp_path / "manifest.json"
            manifest_path.write_text(json.dumps(mock_manifest), encoding="utf-8")
            out_dir = tmp_path / "dist"
            summary = bg.build_geodata(
                manifest_path,
                out_dir,
                fetcher=lambda url: mock_responses[url],
                workers=2,
            )
            self.assertEqual(summary["geosite"]["counts"], {
                "ADBLOCKMIHOMO": 2,
                "CN_DOMAIN": 2,
                "CUSTOM_CLASSICAL": 2,
            })
            self.assertEqual(summary["geoip"]["counts"], {"CN_IP": 2})
            self.assertTrue((out_dir / "geosite.dat").is_file())
            self.assertTrue((out_dir / "geosite.dat.sha256sum").is_file())
            self.assertTrue((out_dir / "geoip.dat").is_file())
            self.assertTrue((out_dir / "geoip.dat.sha256sum").is_file())
            self.assertTrue((out_dir / "build-summary.json").is_file())

            # Re-verify determinism: second build produces byte-identical binaries.
            out_dir_2 = tmp_path / "dist2"
            bg.build_geodata(manifest_path, out_dir_2, fetcher=lambda url: mock_responses[url], workers=2)
            self.assertEqual((out_dir / "geosite.dat").read_bytes(), (out_dir_2 / "geosite.dat").read_bytes())
            self.assertEqual((out_dir / "geoip.dat").read_bytes(), (out_dir_2 / "geoip.dat").read_bytes())


if __name__ == "__main__":
    unittest.main()
