"""Read-only physical-network preflight: no packets or adapter mutation."""
import unittest

from netguard.diagnostics import assess_profile


def profile(**changes):
    row = {
        "name": "Home", "gateway": "192.168.68.1",
        "network": "192.168.68.0/24", "interface": "Wi-Fi",
    }
    return {**row, **changes}


def adapter(**changes):
    row = {
        "name": "Wi-Fi", "ip": "192.168.68.124",
        "network": "192.168.68.0/24",
        "actual_network": "192.168.68.0/24",
        "subnet_mask": "255.255.255.0",
    }
    return {**row, **changes}


class ReadOnlyPreflightTests(unittest.TestCase):
    def test_no_profile_is_not_ready(self):
        result = assess_profile(None, [adapter()])
        self.assertFalse(result["configured"])
        self.assertFalse(result["ready_to_try_scan"])
        self.assertEqual(result["checks"], [])

    def test_active_adapter_and_gateway_are_ready_to_attempt_real_scan(self):
        result = assess_profile(profile(), [adapter()])
        self.assertTrue(result["ready_to_try_scan"])
        self.assertEqual(result["adapter"]["ip"], "192.168.68.124")
        checks = {item["key"]: item for item in result["checks"]}
        self.assertEqual(checks["adapter"]["status"], "passed")
        self.assertEqual(checks["gateway"]["status"], "passed")
        self.assertEqual(checks["capture"]["status"], "not_tested")
        self.assertIn("NOT been tested", checks["gateway"]["detail"])
        self.assertIn("real scan", result["message"])

    def test_mismatching_adapter_never_reports_ready(self):
        result = assess_profile(profile(), [
            adapter(name="Local Area Connection* 13", ip="192.168.137.1",
                    network="192.168.137.0/24",
                    actual_network="192.168.137.0/24"),
        ])
        self.assertFalse(result["ready_to_try_scan"])
        self.assertIn("No connected adapter", result["checks"][2]["detail"])

    def test_ambiguous_auto_adapter_never_guesses_one(self):
        result = assess_profile(profile(interface=""), [
            adapter(name="Wi-Fi"),
            adapter(name="Ethernet", ip="192.168.68.50"),
        ])
        self.assertFalse(result["ready_to_try_scan"])
        self.assertIsNone(result["adapter"])
        self.assertIn("Several connected adapters", result["checks"][2]["detail"])

    def test_gateway_outside_configured_range_is_rejected(self):
        result = assess_profile(profile(gateway="10.0.0.1"), [adapter()])
        self.assertFalse(result["ready_to_try_scan"])
        self.assertEqual(result["checks"][1]["status"], "failed")

    def test_a_bounded_subnet_inside_real_larger_local_subnet_is_allowed(self):
        result = assess_profile(
            profile(gateway="192.168.68.1"),
            [adapter(actual_network="192.168.68.0/23")]
        )
        self.assertTrue(result["ready_to_try_scan"])

    def test_invalid_address_does_not_crash_endpoint(self):
        result = assess_profile(profile(network="not-a-cidr"), [adapter()])
        self.assertFalse(result["ready_to_try_scan"])
        self.assertEqual(result["checks"][0]["status"], "failed")


if __name__ == "__main__":
    unittest.main()
