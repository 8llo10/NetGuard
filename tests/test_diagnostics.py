"""Operator diagnostics distinguish configuration, evidence, and failure."""
import unittest
from datetime import datetime, timezone, timedelta

from netguard.diagnostics import assess_profile, failure_diagnostic, with_runtime


class DiagnosticTests(unittest.TestCase):
    profile = {"name":"Hotspot", "network":"192.168.137.0/24", "gateway":"192.168.137.1", "interface":"Wi-Fi Direct"}
    adapter = {"name":"Wi-Fi Direct","ip":"192.168.137.1","actual_network":"192.168.137.0/24"}

    def test_hosted_gateway_does_not_require_upstream_gateway(self):
        result = assess_profile(self.profile,[self.adapter])
        self.assertTrue(result["ready_to_try_scan"])
        self.assertEqual(next(c for c in result["checks"] if c["key"]=="os_gateway")["title"],"Local gateway")

    def test_non_rfc1918_is_rejected(self):
        profile = dict(self.profile, network="169.254.1.0/24", gateway="169.254.1.1")
        self.assertFalse(assess_profile(profile,[])["ready_to_try_scan"])

    def test_ambiguous_adapter_is_rejected(self):
        self.assertFalse(assess_profile(self.profile,[self.adapter,self.adapter])["ready_to_try_scan"])

    def test_error_messages_do_not_disclose_raw_exception(self):
        error = failure_diagnostic("discovery", PermissionError("secret path"))
        self.assertEqual(error["code"],"CAPTURE_PERMISSION")
        self.assertNotIn("secret path", str(error))

    def test_degraded_source_is_not_full_failure(self):
        result = with_runtime(assess_profile(self.profile,[self.adapter]),{
            "discovery_sources":{"at_utc":datetime.now(timezone.utc).isoformat(),
            "arp":{"status":"failed","detail":"Packet capture unavailable"},
            "windows":{"status":"passed","detail":"Complete hotspot report"}}
        })
        self.assertTrue(result["degraded"])
        self.assertIn("reduced coverage",result["message"])

    def test_stale_outcome_is_not_current(self):
        result = with_runtime(assess_profile(self.profile,[self.adapter]),{
            "discovery_sources":{"at_utc":(datetime.now(timezone.utc)-timedelta(minutes=3)).isoformat(),
            "arp":{"status":"passed","detail":"Discovery completed"}}
        })
        self.assertFalse(any(c["key"]=="runtime_arp" for c in result["checks"]))
        self.assertTrue(any(c["key"]=="runtime" for c in result["checks"]))
