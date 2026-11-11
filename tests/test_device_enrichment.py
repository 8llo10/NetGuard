import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scanner"))
from arp_scan import enrich_devices, guess_device_type, load_labels, resolve_hostnames, vendor_for_mac


class TestDeviceEnrichment(unittest.TestCase):
    def test_type_from_hostname_is_only_guess(self):
        self.assertEqual(guess_device_type("my-iPhone.local"), "Phone / Tablet")
        self.assertEqual(guess_device_type("office-printer"), "Printer")
        self.assertEqual(guess_device_type("DESKTOP-01"), "Computer")
        self.assertIsNone(guess_device_type("office-IT"))
        self.assertIsNone(guess_device_type(None))

    def test_private_mac_has_no_manufacturer(self):
        self.assertIsNone(vendor_for_mac("06:be:a4:d0:22:40"))
        self.assertIsNone(vendor_for_mac("3e:3d:4e:21:41:9d"))

    def test_reverse_dns_success(self):
        with patch("arp_scan.socket.gethostbyaddr", return_value=("office-printer.local", [], ["192.168.1.2"])):
            self.assertEqual(resolve_hostnames([{"ip": "192.168.1.2"}]), ["office-printer.local"])

    def test_reverse_dns_unavailable(self):
        with patch("arp_scan.socket.gethostbyaddr", side_effect=OSError("no PTR")):
            self.assertEqual(resolve_hostnames([{"ip": "192.168.1.2"}]), [None])

    def test_manual_labels_override_guesses(self):
        devices = [{"ip": "192.168.1.2", "mac": "06:be:a4:d0:22:40"}]
        labels = {"06:be:a4:d0:22:40": {"name": "Office Tablet", "device_type": "Tablet", "owner": "IT Team"}}
        with patch("arp_scan.resolve_hostnames", return_value=["office-printer.local"]):
            result = enrich_devices(devices, labels)[0]
        self.assertEqual(result["device_name"], "Office Tablet")
        self.assertEqual(result["device_type"], "Tablet")
        self.assertEqual(result["owner"], "IT Team")
        self.assertEqual(result["device_type_source"], "manual")
        self.assertIsNone(result["manufacturer"])

    def test_unknown_when_names_not_available(self):
        with patch("arp_scan.resolve_hostnames", return_value=[None]):
            result = enrich_devices([{"ip": "192.168.1.2", "mac": "06:be:a4:d0:22:40"}], {})[0]
        self.assertIsNone(result["device_name"])
        self.assertIsNone(result["device_type"])
        self.assertIsNone(result["owner"])

    def test_load_private_labels(self):
        with tempfile.TemporaryDirectory() as tempdir:
            filepath = Path(tempdir) / "labels.json"
            filepath.write_text(json.dumps({"devices": {"06:BE:A4:D0:22:40": {"name": "Test Phone", "owner": "Student"}}}), encoding="utf-8")
            self.assertEqual(load_labels(str(filepath))["06:be:a4:d0:22:40"]["owner"], "Student")

    def test_invalid_mac_label_is_rejected(self):
        with tempfile.TemporaryDirectory() as tempdir:
            filepath = Path(tempdir) / "labels.json"
            filepath.write_text('{"devices": {"not-a-mac": {"name": "Test"}}}', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_labels(str(filepath))
