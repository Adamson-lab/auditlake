import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from auditlake import detect, generate, normalize, store


def loaded():
    d = tempfile.mkdtemp()
    generate.generate(d)
    conn = store.connect()
    for cloud, f in (("aws", "cloudtrail.json"), ("azure", "azure_activity.json"), ("gcp", "gcp_audit.jsonl")):
        store.ingest(conn, normalize.normalize_file(cloud, os.path.join(d, f)), source=f)
    return conn


class NormalizeTests(unittest.TestCase):
    def test_gcp_nanosecond_timestamp(self):
        self.assertEqual(normalize.to_utc("2026-11-20T10:23:45.123456789Z"), "2026-11-20T10:23:45Z")

    def test_offset_converted_to_utc(self):
        self.assertEqual(normalize.to_utc("2026-11-20T12:00:00+02:00"), "2026-11-20T10:00:00Z")

    def test_aws_root_and_failure(self):
        ev = normalize.norm_aws({"eventTime": "2026-11-20T10:00:00Z", "eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com",
                                 "userIdentity": {"type": "Root"}, "responseElements": {"ConsoleLogin": "Failure"}})
        self.assertEqual((ev["actor_type"], ev["outcome"]), ("root", "failure"))

    def test_azure_guest(self):
        ev = normalize.norm_azure({"time": "2026-11-20T10:00:00Z", "operationName": "microsoft.x/y/write", "resultType": "Success",
                                   "identity": {"claims": {"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "a_b.com#EXT#@t.onmicrosoft.com"}}})
        self.assertEqual((ev["actor_type"], ev["action"]), ("guest", "MICROSOFT.X/Y/WRITE"))

    def test_gcp_failure_code(self):
        ev = normalize.norm_gcp({"timestamp": "2026-11-20T10:00:00Z", "protoPayload": {"methodName": "m", "status": {"code": 7}}})
        self.assertEqual(ev["outcome"], "failure")


class DetectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.conn = loaded()
        cls.findings = detect.run_detections(cls.conn)

    def test_all_six_rules_fire(self):
        self.assertEqual({f["rule_id"] for f in self.findings}, {"D001", "D002", "D003", "D004", "D005", "D006"})

    def test_logging_tampering_in_every_cloud(self):
        self.assertEqual({f["cloud"] for f in self.findings if f["rule_id"] == "D002"}, {"aws", "azure", "gcp"})

    def test_azure_gap_detected(self):
        gaps = {c["cloud"] for c in detect.coverage(self.conn) if c["status"] == "GAP"}
        self.assertEqual(gaps, {"azure"})

    def test_ingest_is_idempotent(self):
        before = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        ev = [dict(r) for r in self.conn.execute("SELECT * FROM events LIMIT 5")]
        for e in ev:
            e.pop("row_hash"); e.pop("batch_id")
        self.assertEqual(store.ingest(self.conn, ev), 0)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], before)


class IntegrityTests(unittest.TestCase):
    def test_clean_lake_verifies(self):
        self.assertTrue(store.verify(loaded())[0])

    def test_edit_detected(self):
        c = loaded()
        c.execute("UPDATE events SET actor='nobody' WHERE action='StopLogging'")
        self.assertFalse(store.verify(c)[0])

    def test_delete_detected(self):
        c = loaded()
        c.execute("DELETE FROM events WHERE action='DeleteSink' OR action LIKE '%DeleteSink'")
        ok, probs = store.verify(c)
        self.assertFalse(ok)
        self.assertTrue(any("deleted" in p for p in probs))


if __name__ == "__main__":
    unittest.main()
