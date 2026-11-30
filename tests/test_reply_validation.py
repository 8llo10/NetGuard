"""Strict ARP acceptance tests. Constructed packets only; no network traffic."""
import ipaddress
import unittest
from scapy.all import ARP, Ether
from scanner.arp_scan import interpret_answers
from netguard.inventory import merge_observations

class ReplyValidationTests(unittest.TestCase):
    network = ipaddress.IPv4Network("192.168.1.0/24")
    local = "02:00:00:00:00:01"
    peer = "02:00:00:00:00:02"

    def pair(self, ip="192.168.1.2", mac=None, **changes):
        mac = mac or self.peer
        request = Ether(src=self.local, dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=1, psrc="192.168.1.1", pdst=ip, hwsrc=self.local)
        values = dict(op=2, psrc=ip, pdst="192.168.1.1", hwsrc=mac, hwdst=self.local)
        values.update(changes)
        response = Ether(src=mac, dst=self.local) / ARP(**values)
        return request, response

    def test_valid_and_competing_replies_are_preserved(self):
        pairs = [self.pair(), self.pair(mac="02:00:00:00:00:03")]
        self.assertEqual(len(interpret_answers(pairs, self.network)), 2)

    def test_reject_unrelated_invalid_or_group_replies(self):
        pairs = [
            self.pair(op=1), self.pair(pdst="192.168.1.9"),
            self.pair(psrc="192.168.1.9"),
            self.pair(hwdst="02:00:00:00:00:09"),
            self.pair(mac="01:00:00:00:00:02"),
            self.pair(ip="192.168.1.255"),
            self.pair(ip="192.168.2.2"),
        ]
        self.assertEqual(interpret_answers(pairs, self.network), [])

    def test_same_mac_with_multiple_addresses_is_not_arbitrarily_assigned(self):
        rows = interpret_answers([self.pair(), self.pair(ip="192.168.1.3")], self.network)
        devices = merge_observations(rows, [])
        self.assertEqual(len(devices), 1)
        self.assertIsNone(devices[0]["ip"])
        self.assertTrue(devices[0]["ip_ambiguous"])
