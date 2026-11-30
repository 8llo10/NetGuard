"""Physical lab acceptance: operator attestations must not fabricate scans."""
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from netguard.inventory import connect, ingest_scan
from netguard.lab_acceptance import LAB_CHECKS, acceptance_csv, acceptance_report, record_check


class LabAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "router.sqlite3"
        self.con = connect(str(self.path))

    def tearDown(self):
        self.con.close()
        self.temp.cleanup()

    def save(self, check_id="LAB-01", status="PASS", note="Physically verified on lab.",
             scan_id=None):
        return record_check(
            self.con, check_id=check_id, status=status, note=note,
            scan_id=scan_id, reviewer="admin",
        )

    def test_no_tests_or_scans_are_claimed_as_complete_initially(self):
        report = acceptance_report(self.con)
        self.assertEqual(len(report["checks"]), len(LAB_CHECKS))
        self.assertEqual(report["operator_passed"], 0)
        self.assertEqual(report["counts"]["scans"], 0)
        self.assertFalse(report["all_operator_passed"])
        self.assertTrue(all(item["status"] == "NOT_RUN" for item in report["checks"]))

    def test_operator_can_record_a_router_check_without_claiming_a_scan(self):
        self.save()
        report = acceptance_report(self.con)
        row = report["checks"][0]
        self.assertEqual(row["status"], "PASS")
        self.assertIn("Physically verified", row["note"])
        self.assertEqual(row["reviewer"], "admin")
        self.assertEqual(report["counts"]["scans"], 0)

    def test_observation_check_requires_a_real_scan_and_notes(self):
        with self.assertRaisesRegex(ValueError, "must link to a real saved scan"):
            self.save("LAB-03")
        with self.assertRaisesRegex(ValueError, "at least 8"):
            self.save("LAB-01", note="ok")
        with self.assertRaisesRegex(ValueError, "does not exist"):
            self.save("LAB-03", scan_id="999")
        self.assertEqual(acceptance_report(self.con)["operator_passed"], 0)
        scan_id, _ = ingest_scan(self.con, "192.168.68.0/24", [{
            "ip": "192.168.68.44", "mac": "02:00:00:00:00:44",
        }])
        self.save("LAB-03", scan_id=str(scan_id))
        report = acceptance_report(self.con)
        self.assertEqual(report["counts"]["scans"], 1)
        self.assertEqual(report["checks"][2]["scan_id"], scan_id)
        self.assertEqual(report["operator_passed"], 1)

    def test_foreign_network_scans_cannot_be_reused(self):
        other_path = Path(self.temp.name) / "other.sqlite3"
        with closing(connect(str(other_path))) as foreign:
            ingest_scan(foreign, "10.0.1.0/24", [{
                "ip": "10.0.1.22", "mac": "02:00:00:00:01:22",
            }])
        with self.assertRaisesRegex(ValueError, "does not exist"):
            self.save("LAB-03", scan_id="1")

    def test_invalid_status_and_ids_are_rejected_without_persistence(self):
        for check_id, status in [("BAD", "PASS"), ("LAB-01", "VERIFIED")]:
            with self.assertRaises(ValueError):
                self.save(check_id=check_id, status=status)
        with self.assertRaisesRegex(ValueError, "at most 320"):
            self.save(note="Z" * 321)
        self.assertEqual(acceptance_report(self.con)["operator_passed"], 0)

    def test_status_change_and_sanitized_csv_are_independent_of_raw_notes(self):
        self.save(note="private phone 02:00:00:00:00:44 is known")
        self.save(status="FAIL", note="Could not find the physical router.")
        report = acceptance_report(self.con)
        self.assertEqual(report["checks"][0]["status"], "FAIL")
        self.assertEqual(report["operator_passed"], 0)
        output = acceptance_csv(report)
        self.assertIn("LAB-01", output)
        self.assertIn("FAIL", output)
        self.assertEqual(len(output.splitlines()), len(LAB_CHECKS) + 1)
        self.assertNotIn("02:00:00:00:00:44", output)
        self.assertNotIn("private phone", output)


if __name__ == "__main__":
    unittest.main()
