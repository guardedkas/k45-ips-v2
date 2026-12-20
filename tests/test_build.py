import ipaddress
import json
import os
import sys
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import build  # noqa: E402


def n(value: str):
    return ipaddress.ip_network(value, strict=True)


class IntervalTests(unittest.TestCase):
    def test_merge_adjacent_and_overlapping(self):
        self.assertEqual(
            build.merge_intervals([(10, 20), (0, 5), (6, 9), (15, 25)]),
            [(0, 25)],
        )
        self.assertEqual(build.merge_intervals([(0, 1), (3, 4)]), [(0, 1), (3, 4)])
        self.assertEqual(build.merge_intervals([]), [])

    def test_subtract_splits_boundaries(self):
        self.assertEqual(build.subtract_intervals([(0, 7)], [(2, 3)]), [(0, 1), (4, 7)])
        self.assertEqual(build.subtract_intervals([(0, 7)], [(0, 7)]), [])
        self.assertEqual(build.subtract_intervals([(0, 7)], [(8, 9)]), [(0, 7)])
        self.assertEqual(
            build.subtract_intervals([(0, 10)], [(2, 3), (6, 7)]),
            [(0, 1), (4, 5), (8, 10)],
        )

    def test_intersect_size(self):
        self.assertEqual(build.intersect_size([(0, 10), (20, 30)], [(5, 25)]), 12)


class BuildTests(unittest.TestCase):
    def test_subtracts_partial_ipv4_and_keeps_canonical_network(self):
        sources = [n("23.0.0.0/8")]
        excluded = [n("23.1.0.0/16")]
        final, bad, removed = build.make_final_networks(sources, [], [], excluded)
        self.assertEqual(bad, [])
        self.assertEqual(removed, {4: 0, 6: 0})
        self.assertTrue(final)
        for net in final:
            self.assertFalse(net.overlaps(excluded[0]))
            self.assertEqual(str(ipaddress.ip_network(str(net))), str(net))
        self.assertEqual(
            sum(net.num_addresses for net in final if net.version == 4),
            2**24 - 2**16,
        )
        self.assertFalse(any(net.version == 6 for net in final))

    def test_subtracts_partial_ipv6(self):
        sources = [n("2600:1400::/24")]
        excluded = [n("2600:1401::/32"), n("2600:14ff::/32")]
        final, bad, removed = build.make_final_networks(sources, [], [], excluded)
        self.assertEqual(bad, [])
        self.assertTrue(final)
        self.assertTrue(all(net.version == 6 for net in final))
        for net in final:
            for ex in excluded:
                self.assertFalse(net.overlaps(ex))
        expected = 2**104 - 2**96 - 2**96
        self.assertEqual(sum(net.num_addresses for net in final), expected)

    def test_extra_vpn_added_and_extra_direct_wins(self):
        sources = [n("23.0.0.0/8")]
        excluded = [n("23.128.0.0/9")]
        extra_vpn = [n("8.8.8.0/24"), n("2001:4860::/32")]
        extra_direct = [n("8.8.8.0/25"), n("2001:4860::/33")]
        final, bad, removed = build.make_final_networks(
            sources, extra_vpn, extra_direct, excluded
        )
        self.assertEqual(bad, [])
        self.assertEqual(removed, {4: 128, 6: 2**95})
        texts = {str(x) for x in final}
        self.assertIn("8.8.8.128/25", texts)
        self.assertIn("2001:4860:8000::/33", texts)
        self.assertNotIn("8.8.8.0/25", texts)
        self.assertNotIn("2001:4860::/33", texts)
        self.assertFalse(any(net.overlaps(n("23.128.0.0/9")) for net in final))

    def test_extra_vpn_overlapping_exclusion_is_reported(self):
        sources = [n("23.0.0.0/8")]
        excluded = [n("23.128.0.0/9")]
        extra_vpn = [n("23.200.0.0/16"), n("8.8.8.0/24")]
        final, bad, removed = build.make_final_networks(sources, extra_vpn, [], excluded)
        self.assertEqual(bad, [n("23.200.0.0/16")])
        self.assertIn("8.8.8.0/24", {str(x) for x in final})

    def test_parse_cidr_text(self):
        nets, ignored = build.parse_cidr_text(
            "\n# comment\n// comment\n185.121.227.0/24\nnot-a-cidr\n\n"
        )
        self.assertEqual(nets, [n("185.121.227.0/24")])
        self.assertEqual(ignored, ["not-a-cidr"])

    def test_load_extra_file_is_strict(self):
        path = Path(__file__).with_name("_extra_test.tmp")
        try:
            path.write_text("# ok\n5.6.7.0/24\n", encoding="utf-8")
            self.assertEqual(build.load_extra_file(path), [n("5.6.7.0/24")])
            path.write_text("5.6.7.1/24\n", encoding="utf-8")
            with self.assertRaises(build.BuildError):
                build.load_extra_file(path)
        finally:
            try:
                path.unlink()
            except FileNotFoundError:
                pass

    def test_geoip_dat_roundtrip(self):
        nets = [n("1.1.1.1/32"), n("23.0.0.0/16"), n("2606:4700::/32")]
        data = build.encode_geoip_dat("K45", nets)
        code, parsed = build.parse_geoip_dat(data)
        self.assertEqual(code, "K45")
        self.assertEqual(set(parsed), set(nets))

    def test_text_roundtrip_and_sort(self):
        nets = [n("2606:4700::/32"), n("23.0.0.0/16"), n("1.1.1.1/32")]
        text = build.networks_to_text(nets).decode("ascii")
        self.assertEqual(
            text,
            "1.1.1.1/32\n23.0.0.0/16\n2606:4700::/32\n",
        )

    def test_all_bogons_are_valid(self):
        bogons = build.bogon_networks()
        self.assertTrue(any(x.version == 4 for x in bogons))
        self.assertTrue(any(x.version == 6 for x in bogons))
        for x in bogons:
            self.assertEqual(str(ipaddress.ip_network(str(x))), str(x))


class GitHubMetaTests(unittest.TestCase):
    def test_parse_github_meta_keeps_official_and_cdn_skips_actions(self):
        payload = {key: ["192.0.2.0/24"] for key in build.GITHUB_META_CATEGORIES}
        payload["hooks"] = ["185.199.108.0/22", "185.199.109.0/24"]
        payload["actions"] = ["3.0.0.0/8"]
        payload["actions_macos"] = ["4.0.0.0/8"]
        payload["domains"] = ["github.com"]
        payload["ssh_keys"] = ["ssh-ed25519 AAAA"]
        nets, ignored = build.parse_github_meta(json.dumps(payload))
        self.assertEqual(ignored, [])
        self.assertEqual(len(nets), len(build.GITHUB_META_CATEGORIES) + 1)
        self.assertIn(n("185.199.108.0/22"), nets)
        self.assertIn(n("192.0.2.0/24"), nets)
        self.assertNotIn(n("3.0.0.0/8"), nets)
        self.assertNotIn(n("4.0.0.0/8"), nets)

    def test_parse_github_meta_requires_all_categories(self):
        payload = {key: ["192.0.2.0/24"] for key in build.GITHUB_META_CATEGORIES}
        del payload["api"]
        with self.assertRaises(build.BuildError):
            build.parse_github_meta(json.dumps(payload))

    def test_parse_github_meta_rejects_invalid_cidr(self):
        payload = {key: ["192.0.2.0/24"] for key in build.GITHUB_META_CATEGORIES}
        payload["web"] = ["not-a-cidr"]
        with self.assertRaises(build.BuildError):
            build.parse_github_meta(json.dumps(payload))


class FetchAuthTests(unittest.TestCase):
    class _Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, limit):
            return b"ok"

    def _headers_for(self, url, token):
        captured = {}
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_TOKEN"}
        if token is not None:
            env["GITHUB_TOKEN"] = token

        def fake_urlopen(req, timeout):
            captured.update(dict(req.header_items()))
            return self._Response()

        with mock.patch.dict(os.environ, env, clear=True), mock.patch(
            "urllib.request.urlopen", side_effect=fake_urlopen
        ):
            self.assertEqual(
                build.fetch_bytes(url, label="test"),
                b"ok",
            )
        return {key.lower(): value for key, value in captured.items()}

    def test_api_github_uses_bearer_token(self):
        headers = self._headers_for("https://api.github.com/meta", "test-token")
        self.assertEqual(headers.get("authorization"), "Bearer test-token")
        self.assertIn("k45-ips-v2-builder", headers.get("user-agent", ""))

    def test_api_github_is_anonymous_without_token(self):
        headers = self._headers_for("https://api.github.com/meta", None)
        self.assertNotIn("authorization", headers)

    def test_token_is_not_sent_to_other_hosts(self):
        headers = self._headers_for("https://antifilter.download/list/ip.lst", "test-token")
        self.assertNotIn("authorization", headers)


if __name__ == "__main__":
    unittest.main()
