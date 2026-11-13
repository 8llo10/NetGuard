"""OpenWrt native Wi-Fi client connector: no device/network probes in tests."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from contextlib import closing

from netguard.inventory import connect, ingest_scan
from netguard.openwrt import (
    event_stream_command, parse_clients, parse_hostapd_event, parse_interfaces,
    parse_neighbors, read_associated_clients, ssh_args, validate_openwrt_profile,
)
from netguard.wifi_presence import (
    connected_stations, record_hostapd_event, record_snapshot, station_events,
)


def profile(**changes):
    return {"id": 1, "mode": "openwrt_ssh", "name": "OpenWrt Lab",
            "network": "192.168.68.0/24", "gateway": "192.168.68.1",
            "interface": "Wi-Fi", "ssh_user": "root", "ssh_port": 22,
            **changes}


class OpenWrtConnectorTests(unittest.TestCase):
    def test_ssh_uses_verified_known_hosts_and_no_password(self):
        argv = ssh_args(profile(), "ubus list 'hostapd.*'")
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertIn("BatchMode=yes", argv)
        self.assertIn("PasswordAuthentication=no", argv)
        self.assertIn("root@192.168.68.1", argv)
        self.assertNotIn("StrictHostKeyChecking=no", argv)
        self.assertIn("logread -f -l 0", event_stream_command(profile()))
        with self.assertRaises(ValueError):
            validate_openwrt_profile(profile(ssh_user="root; reboot"))
        with self.assertRaises(ValueError):
            validate_openwrt_profile(profile(gateway="8.8.8.8"))
        with self.assertRaises(ValueError):
            validate_openwrt_profile(profile(ssh_port=65536))

    def test_clients_are_real_ap_associations_not_random_names(self):
        raw = json.dumps({"clients": {
            "8a:6c:fd:f1:fc:84": {"assoc": True, "authorized": True, "signal": -45},
            "02:00:00:00:00:11": {"assoc": False, "authorized": False},
            "02:00:00:00:00:12": {"assoc": True, "authorized": False},
        }})
        result = parse_clients(raw, "hostapd.wlan0", {
            "8a:6c:fd:f1:fc:84": "192.168.68.72",
        })
        self.assertEqual(len(result), 2)
        self.assertTrue(result["8a:6c:fd:f1:fc:84"]["authenticated"])
        self.assertEqual(result["8a:6c:fd:f1:fc:84"]["ip"], "192.168.68.72")
        self.assertIsNone(result["02:00:00:00:00:12"]["ip"])

    def test_incomplete_or_invalid_ap_read_is_not_an_offline_event(self):
        with self.assertRaisesRegex(ValueError, "No OpenWrt"):
            parse_interfaces("hostapd\nrandom.object")
        with self.assertRaisesRegex(ValueError, "unexpected format"):
            parse_clients('{"unexpected":{}}', "hostapd.wlan0", {})
        with patch("netguard.openwrt.router_command", side_effect=[
            "hostapd.wlan0\nhostapd.wlan1", "192.168.68.8 dev br-lan lladdr 8a:6c:fd:f1:fc:84 REACHABLE",
            '{"clients":{"8a:6c:fd:f1:fc:84":{"assoc":true}}}',
            ConnectionError("Second AP unreachable"),
        ]):
            with self.assertRaises(ConnectionError):
                read_associated_clients(profile())

    def test_ip_neighbor_lookup_failure_does_not_hide_router_association(self):
        def simulated(_profile, command):
            if command == "ubus list 'hostapd.*'":
                return "hostapd.wlan0"
            if command == "ip -4 neigh show":
                raise ConnectionError("Router neighbor service unavailable")
            if command == "ubus call hostapd.wlan0 get_clients":
                return '{"clients":{"8a:6c:fd:f1:fc:84":{"assoc":true}}}'
            raise AssertionError(command)
        with patch("netguard.openwrt.router_command", side_effect=simulated):
            stations = read_associated_clients(profile())
        self.assertEqual(len(stations), 1)
        self.assertIsNone(stations[0]["ip"])

    def test_complete_ap_response_read_directly_via_router(self):
        commands = []
        def mock(profile, command):
            commands.append(command)
            return {
                "ubus list 'hostapd.*'": "hostapd.wlan0\nhostapd.wlan1\n",
                "ip -4 neigh show":
                    "192.168.68.44 dev br-lan lladdr 8a:6c:fd:f1:fc:84 STALE\n"
                    "10.8.4.3 dev eth0 lladdr 02:00:00:00:00:22 STALE",
                "ubus call hostapd.wlan0 get_clients":
                    '{"clients":{"8a:6c:fd:f1:fc:84":{"assoc":true,"authorized":true}}}',
                "ubus call hostapd.wlan1 get_clients":
                    '{"clients":{"02:00:00:00:00:25":{"assoc":true}}}',
            }[command]
        with patch("netguard.openwrt.router_command", side_effect=mock):
            items = read_associated_clients(profile())
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["ip"], "192.168.68.44")
        self.assertIsNone(items[1]["ip"])
        self.assertEqual(len(commands), 4)

    def test_ip_neighbor_filter_rejects_other_subnets(self):
        output = ("192.168.68.70 dev br-lan lladdr 8a:6c:fd:f1:fc:84 REACHABLE\n"
                  "10.0.0.30 dev eth0 lladdr 02:00:00:00:00:30 REACHABLE")
        values = parse_neighbors(output, "192.168.68.0/24")
        self.assertEqual(len(values), 1)
        self.assertEqual(values["8a:6c:fd:f1:fc:84"], "192.168.68.70")

    def test_only_hostapd_station_messages_are_events(self):
        first = parse_hostapd_event(
            "Sat Nov 14 07:40:18 hostapd: wlan0: AP-STA-CONNECTED 8a:6c:fd:f1:fc:84"
        )
        second = parse_hostapd_event(
            "Sat Nov 14 07:40:22 hostapd: wlan0: AP-STA-DISCONNECTED 8a:6c:fd:f1:fc:84"
        )
        self.assertEqual(first["event_type"], "CONNECTED")
        self.assertEqual(second["event_type"], "DISCONNECTED")
        self.assertEqual(first["source"], "HOSTAPD_LIVE_LOG")
        self.assertIsNone(parse_hostapd_event("syslog: wlan0: MAC changed"))


class WifiDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.con = connect(str(Path(self.tmp.name) / "network.sqlite3"))
        self.network = "192.168.68.0/24"
        self.mac = "8a:6c:fd:f1:fc:84"

    def tearDown(self):
        self.con.close()
        self.tmp.cleanup()

    def station(self, ip="192.168.68.77"):
        return {"mac": self.mac, "ip": ip,
                "ap_interface": "hostapd.wlan0", "authenticated": True}

    def test_bootstrap_snapshot_has_no_invented_join_event(self):
        counts = record_snapshot(self.con, [self.station()], baseline=True, subnet=self.network)
        self.assertEqual(counts["associated_count"], 1)
        self.assertEqual(station_events(self.con), [])
        self.assertEqual(len(connected_stations(self.con)), 1)
        record_snapshot(self.con, [], baseline=False, subnet=self.network)
        events = station_events(self.con)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["source"], "ASSOCIATION_SNAPSHOT_CHANGE")
        self.assertEqual(events[0]["event_type"], "DISCONNECTED")
        self.assertEqual(len(connected_stations(self.con)), 0)
        record_snapshot(self.con, [self.station(None)], baseline=False, subnet=self.network)
        events = station_events(self.con)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["event_type"], "CONNECTED")

    def test_unchanged_snapshot_has_no_fake_transition(self):
        record_snapshot(self.con, [self.station()], baseline=True, subnet=self.network)
        for _ in range(3):
            record_snapshot(self.con, [self.station()], baseline=False, subnet=self.network)
        self.assertEqual(station_events(self.con), [])

    def test_failed_outside_subnet_snapshot_keeps_previous_state(self):
        record_snapshot(self.con, [self.station()], baseline=True, subnet=self.network)
        with self.assertRaises(ValueError):
            record_snapshot(self.con, [self.station("10.20.30.1")], baseline=False, subnet=self.network)
        self.assertEqual(len(connected_stations(self.con)), 1)
        self.assertEqual(station_events(self.con), [])

    def test_hostapd_stream_events_are_distinct_from_snapshot_inferences(self):
        connected = {"mac": self.mac, "event_type": "CONNECTED",
                     "source": "HOSTAPD_LIVE_LOG", "ap_interface": "wlan0"}
        disconnected = {**connected, "event_type": "DISCONNECTED"}
        self.assertTrue(record_hostapd_event(self.con, connected))
        self.assertFalse(record_hostapd_event(self.con, connected))
        self.assertEqual(station_events(self.con)[0]["source"], "HOSTAPD_LIVE_LOG")
        self.assertTrue(record_hostapd_event(self.con, disconnected))
        self.assertEqual([x["event_type"] for x in station_events(self.con)],
                         ["DISCONNECTED", "CONNECTED"])
        self.assertFalse(connected_stations(self.con))

    def test_snapshot_transition_upgraded_when_real_router_event_arrives(self):
        record_snapshot(self.con, [], baseline=True, subnet=self.network)
        record_snapshot(self.con, [self.station()], baseline=False, subnet=self.network)
        event = {"mac": self.mac, "event_type": "CONNECTED",
                 "source": "HOSTAPD_LIVE_LOG", "ap_interface": "wlan0"}
        self.assertTrue(record_hostapd_event(self.con, event))
        rows = station_events(self.con)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["source"], "HOSTAPD_LIVE_LOG")

    def test_optional_ip_and_trust_record_join_correctly(self):
        ingest_scan(self.con, self.network, [{
            "mac": self.mac, "ip": "192.168.68.77",
        }])
        record_snapshot(self.con, [self.station(None)], baseline=True, subnet=self.network)
        self.assertEqual(len(connected_stations(self.con)), 1)
        self.assertIsNotNone(connected_stations(self.con)[0]["trust_status"])


if __name__ == "__main__":
    unittest.main()
