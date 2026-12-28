import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.siem import connect, normalize, ingest_file


class SIEMTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = connect(Path(self.temp.name) / "test.db")
        self.sample = {
            "Event": {
                "System": {
                    "Provider_attributes": {"Name": "TestProvider"},
                    "EventID": 4688,
                    "EventRecordID": 10,
                    "Channel": "Security",
                    "Computer": "TEST-PC",
                    "TimeCreated_attributes": {
                        "SystemTime": "2026-12-28T10:00:00Z"
                    },
                },
                "EventData": {
                    "SubjectUserName": "analyst",
                    "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
                    "CommandLine": "cmd.exe /c whoami",
                },
            }
        }

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def test_normalization(self):
        result = normalize(self.sample, "test.json")
        self.assertEqual(result["event_id"], 4688)
        self.assertEqual(result["computer"], "TEST-PC")
        self.assertEqual(result["username"], "analyst")
        self.assertEqual(result["severity"], "informational")

    def test_ingestion_and_duplicate_handling(self):
        path = Path(self.temp.name) / "events.json"
        path.write_text(json.dumps([self.sample]))

        first = ingest_file(self.db, path)
        second = ingest_file(self.db, path)

        self.assertEqual(first, (1, 0, 0))
        self.assertEqual(second, (0, 1, 0))

        count = self.db.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        self.assertEqual(count, 1)

    def test_event_data_preserved(self):
        result = normalize(self.sample, "test.json")
        data = json.loads(result["event_data"])
        self.assertEqual(data["SubjectUserName"], "analyst")

    def test_missing_optional_fields(self):
        sample = {
            "Event": {
                "System": {"EventID": 1},
                "EventData": {},
            }
        }
        result = normalize(sample, "test.json")
        self.assertEqual(result["event_id"], 1)
        self.assertIsNone(result["computer"])


if __name__ == "__main__":
    unittest.main()
