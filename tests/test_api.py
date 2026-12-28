import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import api


class TestSentinelForgeAPI(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test.db"

        self.db_patch = patch.object(api, "DB_PATH", self.db_path)
        self.db_patch.start()

        db = api.connect(api.DB_PATH)

        db.execute("""
            INSERT INTO events (
                event_uid, source_file, timestamp, event_id,
                provider, channel, computer, username,
                process_name, severity, event_data, raw_json, ingested_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            "test-event-001",
            "test.json",
            "2026-12-28T10:00:00Z",
            4732,
            "Microsoft-Windows-Security-Auditing",
            "Security",
            "TEST-PC",
            "test-user",
            "net.exe",
            "informational",
            '{"TargetSid":"S-1-5-32-544"}',
            '{}',
            "2026-12-28T10:01:00Z",
        ))

        db.execute("""
            INSERT INTO alerts (
                alert_uid, title, description, severity,
                status, source_event_id, mitre_technique, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            "test-alert-001",
            "Test Administrators Change",
            "Test alert description",
            "medium",
            "open",
            1,
            "T1098.007",
            "2026-12-28T10:02:00Z",
        ))

        db.execute("""
            INSERT INTO incidents (
                title, description, severity, status,
                analyst_notes, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            "Test Incident",
            "Test incident description",
            "medium",
            "open",
            "",
            "2026-12-28T10:03:00Z",
            "2026-12-28T10:03:00Z",
        ))

        db.commit()
        db.close()

        self.client = TestClient(api.app)

    def tearDown(self):
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def test_health(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "healthy")

    def test_stats(self):
        response = self.client.get("/api/stats")
        data = response.json()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(data["totals"]["events"], 1)
        self.assertEqual(data["totals"]["alerts"], 1)
        self.assertEqual(data["totals"]["incidents"], 1)

    def test_events(self):
        response = self.client.get("/api/events?limit=10")
        data = response.json()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["items"][0]["event_id"], 4732)
        self.assertNotIn("raw_json", data["items"][0])

    def test_event_filter(self):
        response = self.client.get("/api/events?event_id=4732")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["total"], 1)

    def test_alerts_include_source_event(self):
        response = self.client.get("/api/alerts")
        data = response.json()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["items"][0]["source_event_type"], 4732)
        self.assertEqual(data["items"][0]["mitre_technique"], "T1098.007")

    def test_incidents(self):
        response = self.client.get("/api/incidents")
        data = response.json()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["items"][0]["title"], "Test Incident")

    def test_create_incident(self):
        response = self.client.post("/api/incidents", json={
            "title": "Suspicious Account Activity",
            "description": "Investigate unexpected account activity.",
            "severity": "high",
            "analyst_notes": "Initial triage started."
        })

        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json()["status"], "open")
        self.assertEqual(response.json()["severity"], "high")

    def test_get_incident_by_id(self):
        response = self.client.get("/api/incidents/1")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["title"], "Test Incident")

    def test_update_incident_status_and_notes(self):
        response = self.client.patch("/api/incidents/1", json={
            "status": "investigating",
            "analyst_notes": "Evidence review in progress."
        })

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "investigating")
        self.assertEqual(
            response.json()["analyst_notes"],
            "Evidence review in progress."
        )

    def test_update_missing_incident(self):
        response = self.client.patch("/api/incidents/999", json={
            "status": "resolved"
        })

        self.assertEqual(response.status_code, 404)

    def test_invalid_incident_severity(self):
        response = self.client.post("/api/incidents", json={
            "title": "Invalid Severity Test",
            "severity": "urgent"
        })

        self.assertEqual(response.status_code, 422)
if __name__ == "__main__":
    unittest.main()
