import json
import tempfile
import unittest
from pathlib import Path

from backend.siem import connect
from backend.detection import detect_admin_group_changes


class AdminDetectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = connect(Path(self.temp.name) / "test.db")

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def add_event(self, uid, group_sid):
        data = {
            "SubjectUserName": "SYSTEM",
            "TargetSid": group_sid,
            "TargetUserName": "Administrators",
            "MemberSid": "S-1-5-21-1000",
        }

        self.db.execute("""
            INSERT INTO events (
                event_uid, source_file, timestamp, event_id,
                event_data, raw_json, ingested_at
            )
            VALUES (?, 'test.json', '2026-12-28T10:00:00Z',
                    4732, ?, '{}', '2026-12-28T10:00:00Z')
        """, (uid, json.dumps(data)))
        self.db.commit()

    def test_administrators_membership_change_creates_alert(self):
        self.add_event("admin-event", "S-1-5-32-544")

        result = detect_admin_group_changes(self.db)

        self.assertEqual(result["matched"], 1)
        self.assertEqual(result["inserted"], 1)

        alert = self.db.execute(
            "SELECT * FROM alerts"
        ).fetchone()

        self.assertEqual(alert["severity"], "medium")
        self.assertEqual(alert["mitre_technique"], "T1098.007")
        self.assertEqual(alert["source_event_id"], 1)

    def test_users_group_change_does_not_alert(self):
        self.add_event("users-event", "S-1-5-32-545")

        result = detect_admin_group_changes(self.db)

        self.assertEqual(result["matched"], 0)
        self.assertEqual(result["inserted"], 0)

    def test_repeated_runs_do_not_duplicate_alerts(self):
        self.add_event("repeat-event", "S-1-5-32-544")

        first = detect_admin_group_changes(self.db)
        second = detect_admin_group_changes(self.db)

        self.assertEqual(first["inserted"], 1)
        self.assertEqual(second["inserted"], 0)
        self.assertEqual(second["duplicates"], 1)

        count = self.db.execute(
            "SELECT COUNT(*) FROM alerts"
        ).fetchone()[0]

        self.assertEqual(count, 1)


if __name__ == "__main__":
    unittest.main()
