import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scanner'))
from arp_scan import validate_network


class TestNetworkGuard(unittest.TestCase):
    def test_home_network(self):
        self.assertEqual(str(validate_network('192.168.1.0/24')), '192.168.1.0/24')

    def test_other_private_networks(self):
        self.assertEqual(str(validate_network('10.0.0.0/24')), '10.0.0.0/24')
        self.assertEqual(str(validate_network('172.16.2.0/24')), '172.16.2.0/24')

    def test_rejects_public_networks(self):
        for text in ['8.8.8.0/24', '1.1.1.0/24', '169.254.1.0/24']:
            with self.subTest(text=text), self.assertRaises(ValueError):
                validate_network(text)

    def test_rejects_large_subnet(self):
        with self.assertRaises(ValueError):
            validate_network('192.168.0.0/16')

    def test_rejects_host_without_network_base(self):
        with self.assertRaises(ValueError):
            validate_network('192.168.1.25/24')

    def test_rejects_ipv6(self):
        with self.assertRaises(ValueError):
            validate_network('fd00::/64')


if __name__ == '__main__':
    unittest.main()
