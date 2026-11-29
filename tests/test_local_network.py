"""Network safety tests: pure mocked interfaces, never send ARP traffic."""
from __future__ import annotations
import ipaddress
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from netguard.network import (
    active_ipv4_adapters, scan_adapter,
    local_infrastructure_identities, only_remote_clients,
)
import psutil

IFACES = {
    "Wi-Fi": [SimpleNamespace(family=socket.AF_INET, address="192.168.68.116", netmask="255.255.255.0")],
    "Ethernet": [SimpleNamespace(family=socket.AF_INET, address="169.254.213.5", netmask="255.255.0.0")],
    "VPN": [SimpleNamespace(family=socket.AF_INET, address="10.40.2.17", netmask="255.255.0.0")],
}
STATS = {name:SimpleNamespace(isup=True) for name in IFACES}

class AdapterSafetyTests(unittest.TestCase):
    def setUp(self):
        self.p1=patch("netguard.network.psutil.net_if_addrs",return_value=IFACES)
        self.p2=patch("netguard.network.psutil.net_if_stats",return_value=STATS)
        self.p1.start();self.p2.start()

    def tearDown(self):
        self.p1.stop();self.p2.stop()

    def test_windows_home_network_detected(self):
        devices=active_ipv4_adapters()
        wifi=next(x for x in devices if x["name"]=="Wi-Fi")
        self.assertEqual(wifi["network"],"192.168.68.0/24")
        self.assertEqual(wifi["ip"],"192.168.68.116")
        self.assertFalse(any(x["name"]=="Ethernet" for x in devices))
        vpn=next(x for x in devices if x["name"]=="VPN")
        self.assertTrue(vpn["limited"])
        self.assertEqual(vpn["network"],"10.40.2.0/24")

    def test_current_network_matches_wifi(self):
        network=ipaddress.IPv4Network("192.168.68.0/24")
        self.assertEqual(scan_adapter(network)["name"],"Wi-Fi")

    def test_windows_hotspot_host_and_self_mac_are_not_remote_clients(self):
        network = ipaddress.IPv4Network("192.168.137.0/24")
        adapters = {
            "Local Area Connection* 13": [
                SimpleNamespace(
                    family=socket.AF_INET, address="192.168.137.1",
                    netmask="255.255.255.0",
                ),
                SimpleNamespace(
                    family=psutil.AF_LINK, address="02-10-20-30-40-50",
                    netmask=None,
                ),
            ],
            "Wi-Fi": [
                SimpleNamespace(
                    family=psutil.AF_LINK, address="00:22:33:44:55:66",
                    netmask=None,
                )
            ],
        }
        with patch("netguard.network.psutil.net_if_addrs", return_value=adapters):
            ips, macs = local_infrastructure_identities(
                network, adapter_ip="192.168.137.1", gateway="192.168.137.1",
            )
        self.assertEqual(ips, {"192.168.137.1"})
        self.assertEqual(macs, {"02:10:20:30:40:50", "00:22:33:44:55:66"})
        clients = only_remote_clients(
            [
                {"ip": "192.168.137.1", "mac": "aa:bb:cc:dd:ee:01"},
                {"ip": "192.168.137.8", "mac": "02:10:20:30:40:50"},
                {"ip": "192.168.137.9", "mac": "00:22:33:44:55:66"},
                {"ip": "192.168.137.2", "mac": "aa:bb:cc:dd:ee:02"},
                {"ip": "192.168.137.3", "mac": "aa:bb:cc:dd:ee:03"},
            ],
            local_ips=ips, local_macs=macs,
        )
        self.assertEqual(
            [item["ip"] for item in clients],
            ["192.168.137.2", "192.168.137.3"],
        )

    def test_reject_unreachable_network_even_when_private(self):
        with self.assertRaisesRegex(ValueError,"does not match"):
            scan_adapter(ipaddress.IPv4Network("192.168.1.0/24"))

    def test_reject_disconnected_or_wrong_adapter(self):
        with self.assertRaisesRegex(ValueError,"does not match"):
            scan_adapter(ipaddress.IPv4Network("192.168.68.0/24"),"Ethernet")

if __name__=="__main__":
    unittest.main()
