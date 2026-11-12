"""Customer LAN agent integration tests; no real network probe in CI."""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

AGENT_PATH = Path(__file__).resolve().parents[1] / "client-lab" / "agent.py"
spec = importlib.util.spec_from_file_location("netguard_client_agent", AGENT_PATH)
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)

ONE_NETWORK = [{"id":"Wi-Fi|192.168.88.12","name":"Wi-Fi",
                "ip":"192.168.88.12","cidr":"192.168.88.0/24","limited":False}]
ONE_DEVICE = [{"ip":"192.168.88.44","mac":"02:00:00:00:00:44","responses":2}]


class CustomerLabTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.old_db = agent.DB
        self.old_data = agent.DATA
        agent.DATA = Path(self.temp.name)
        agent.DB = agent.DATA / "client-lab.sqlite3"
        self.client = agent.app.test_client()
        self.base = "http://127.0.0.1:17888"
        self.patched = patch.object(agent,"local_networks",return_value=ONE_NETWORK)
        self.patched.start()

    def tearDown(self):
        self.patched.stop()
        agent.DB = self.old_db
        agent.DATA = self.old_data
        self.temp.cleanup()

    def get(self,path):
        return self.client.get(path,base_url=self.base)

    def post(self,path,data,token=None):
        return self.client.post(path,base_url=self.base,json=data,
            headers={"X-NetGuard-Token":token if token is not None else agent.SESSION_TOKEN})

    def test_client_dashboard_serves_actual_local_interface(self):
        result=self.get("/")
        self.assertEqual(result.status_code,200)
        self.assertIn("فحص الشبكة الحقيقي".encode(),result.data)
        self.assertIn(b"/api/scan",result.data)

    def test_status_has_no_fake_devices_at_start(self):
        result=self.get("/api/status")
        self.assertEqual(result.status_code,200)
        self.assertEqual(result.json["devices"],[])
        self.assertEqual(result.json["networks"],ONE_NETWORK)
        self.assertEqual(result.json["source"],"REAL_ARP_PARTIAL")

    def test_denies_wrong_host_even_on_local_server(self):
        result=self.client.get("/",base_url="http://random.example:17888")
        self.assertEqual(result.status_code,403)

    def test_post_needs_csrf(self):
        result=self.post("/api/scan",{"authorized":True,"network_id":ONE_NETWORK[0]["id"]},token="wrong")
        self.assertEqual(result.status_code,403)

    def test_needs_explicit_network_permission(self):
        result=self.post("/api/scan",{"network_id":ONE_NETWORK[0]["id"]})
        self.assertEqual(result.status_code,400)
        self.assertIn("authorization",result.json["error"])

    def test_cannot_probe_unconfigured_network(self):
        with patch.object(agent,"discover") as discover:
            result=self.post("/api/scan",{"network_id":"LAN|8.8.8.0/24","authorized":True})
        self.assertEqual(result.status_code,400)
        discover.assert_not_called()

    def test_real_responses_create_first_seen_and_persist(self):
        with patch.object(agent,"discover",return_value=ONE_DEVICE) as real_probe:
            result=self.post("/api/scan",{"network_id":ONE_NETWORK[0]["id"],"authorized":True})
            self.assertEqual(result.status_code,200)
            self.assertEqual(result.json["observed"],1)
            self.assertEqual(result.json["network"],"192.168.88.0/24")
            real_probe.assert_called_once_with("192.168.88.0/24","192.168.88.12")
            again=self.post("/api/scan",{"network_id":ONE_NETWORK[0]["id"],"authorized":True})
            self.assertEqual(again.status_code,200)
        result=self.get("/api/status").json
        self.assertEqual(len(result["devices"]),1)
        self.assertTrue(result["devices"][0]["seen"])
        self.assertEqual(len(result["alerts"]),1)  # First seen only
        self.assertEqual(len(result["history"]),2)

    def test_no_response_never_deletes_device(self):
        with patch.object(agent,"discover",side_effect=[ONE_DEVICE,[]]):
            for _ in range(2):
                self.post("/api/scan",{"network_id":ONE_NETWORK[0]["id"],"authorized":True})
        result=self.get("/api/status").json
        self.assertEqual(len(result["devices"]),1)
        self.assertFalse(result["devices"][0]["seen"])

    def test_trust_and_label_remain_saved(self):
        with patch.object(agent,"discover",return_value=ONE_DEVICE):
            self.post("/api/scan",{"network_id":ONE_NETWORK[0]["id"],"authorized":True})
        res=self.post("/api/trust",{"mac":ONE_DEVICE[0]["mac"],"trusted":True,"name":"Phone Test"})
        self.assertEqual(res.status_code,200)
        info=self.get("/api/status").json["devices"][0]
        self.assertEqual(info["name"],"Phone Test")
        self.assertEqual(info["trusted"],1)

    def test_reject_invalid_mac_not_six_pairs(self):
        res=self.post("/api/trust",{"mac":"abc:d:ef:ab:cd:ef","trusted":True})
        self.assertEqual(res.status_code,400)

    def test_scan_failure_is_not_silent_success(self):
        with patch.object(agent,"discover",side_effect=RuntimeError("Npcap missing")):
            res=self.post("/api/scan",{"network_id":ONE_NETWORK[0]["id"],"authorized":True})
        self.assertEqual(res.status_code,503)
        self.assertIn("Npcap missing",res.json["error"])
        self.assertEqual(self.get("/api/status").json["history"],[])


if __name__=="__main__":
    unittest.main()
