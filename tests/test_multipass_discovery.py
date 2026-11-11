"""Mocked multi-pass tests; do NOT scan a real network during automated tests."""
import ipaddress
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scanner"))
from arp_scan import discover


def reply(ip, mac):
    return {"ip": ip, "mac": mac, "hostname": None}


class MultipassScannerTests(unittest.TestCase):
    def setUp(self):
        self.network = ipaddress.IPv4Network("192.168.68.0/24")

    @patch("arp_scan.time.sleep", return_value=None)
    @patch("arp_scan._probe_once")
    def test_union_preserves_devices_seen_in_different_passes(self, probe, sleep):
        probe.side_effect = [
            [reply("192.168.68.10", "00:11:22:33:44:10")],
            [reply("192.168.68.20", "00:11:22:33:44:20")],
            [reply("192.168.68.10", "00:11:22:33:44:10")],
        ]
        found = discover(self.network, None, 3, passes=3)
        self.assertEqual([x["ip"] for x in found], ["192.168.68.10", "192.168.68.20"])
        self.assertEqual([x["arp_passes_seen"] for x in found], [2, 1])
        self.assertEqual(probe.call_count, 3)
        self.assertEqual(sleep.call_count, 2)

    @patch("arp_scan._probe_once")
    def test_one_pass_does_not_wait(self, probe):
        probe.return_value = [reply("192.168.68.11", "00:11:22:33:44:11")]
        with patch("arp_scan.time.sleep") as sleep:
            found = discover(self.network, None, 2, passes=1)
        self.assertEqual(found[0]["arp_passes_seen"], 1)
        sleep.assert_not_called()

    @patch("arp_scan.time.sleep", return_value=None)
    @patch("arp_scan._probe_once")
    def test_all_empty(self, probe, _):
        probe.return_value = []
        self.assertEqual(discover(self.network, None, 3), [])

    def test_reject_too_many_passes(self):
        with self.assertRaises(ValueError):
            discover(self.network, None, 3, passes=6)

    @patch("arp_scan.time.sleep", return_value=None)
    @patch("arp_scan._probe_once")
    def test_duplicate_replies_not_double_counted(self, probe, _):
        device = reply("192.168.68.10", "00:11:22:33:44:10")
        probe.side_effect = [[device, device], [device]]
        found = discover(self.network, None, 3, passes=2)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["arp_passes_seen"], 2)


if __name__ == "__main__":
    unittest.main()
