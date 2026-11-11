import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scanner"))
from arp_scan import resolve_hostnames, resolve_windows_netbios


class TestNames(unittest.TestCase):
    @patch("arp_scan.sys.platform", "win32")
    @patch("arp_scan.subprocess.run")
    def test_netbios_name(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, "NAME <00> GROUP Registered\nDESKTOP-123 <00> UNIQUE Registered\nDESKTOP-123 <20> UNIQUE Registered")
        self.assertEqual(resolve_windows_netbios("192.168.68.20"), "DESKTOP-123")
        self.assertEqual(run.call_args.args[0], ["nbtstat", "-A", "192.168.68.20"])

    @patch("arp_scan.sys.platform", "win32")
    @patch("arp_scan.subprocess.run", side_effect=subprocess.TimeoutExpired("nbtstat", 1))
    def test_netbios_timeout(self, _):
        self.assertIsNone(resolve_windows_netbios("192.168.68.20"))

    @patch("arp_scan.socket.gethostname", return_value="MY-LAPTOP")
    @patch("arp_scan.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("192.168.68.119", 0))])
    @patch("arp_scan.socket.gethostbyaddr", side_effect=OSError("no DNS"))
    def test_local_machine(self, *_):
        self.assertEqual(resolve_hostnames([{"ip": "192.168.68.119"}]), ["MY-LAPTOP"])

    @patch("arp_scan.resolve_windows_netbios", return_value="OFFICE-PC")
    @patch("arp_scan.socket.gethostbyaddr", side_effect=OSError("no DNS"))
    def test_fallback_to_netbios(self, *_):
        self.assertEqual(resolve_hostnames([{"ip": "192.168.68.20"}]), ["OFFICE-PC"])


if __name__ == "__main__":
    unittest.main()
