import tempfile
import unittest
from pathlib import Path

from backend.siem import connect
from backend.detection import detect_encoded_powershell


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = connect(Path(self.temp.name) / "test.db")

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def add_event(self, event_id, process, command, uid):
        self.db.execute("""
            INSERT INTO events (
                event_uid, source_file, timestamp, event_id,
                username, process_name, command_line,
                event_data, raw_json, ingested_at
            )
            VALUES (?, 'test.json', '2026-12-28T10:00:00Z', ?,
                    'analyst', ?, ?, '{}', '{}',
                    '2026-12-28T10:00:00Z')
        """, (uid, event_id, process, command))
        self.db.commit()

    def test_encoded_powershell_creates_high_alert(self):
        self.add_event(
            1,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell.exe -NoProfile -EncodedCommand ABC123",
            "encoded-event",
        )

        result = detect_encoded_powershell(self.db)

        self.assertEqual(result["matched"], 1)
        self.assertEqual(result["inserted"], 1)

        alert = self.db.execute(
            "SELECT * FROM alerts"
        ).fetchone()

        self.assertEqual(alert["severity"], "high")
        self.assertEqual(alert["status"], "open")
        self.assertEqual(alert["mitre_technique"], "T1059.001")

    def test_normal_powershell_does_not_alert(self):
        self.add_event(
            1,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell.exe -NoProfile -Command Get-Date",
            "normal-event",
        )

        result = detect_encoded_powershell(self.db)

        self.assertEqual(result["matched"], 0)
        self.assertEqual(result["inserted"], 0)

    def test_non_powershell_process_does_not_alert(self):
        self.add_event(
            1,
            r"C:\Windows\System32\cmd.exe",
            "cmd.exe -EncodedCommand ABC123",
            "cmd-event",
        )

        result = detect_encoded_powershell(self.db)

        self.assertEqual(result["matched"], 0)
        self.assertEqual(result["inserted"], 0)

    def test_repeated_runs_do_not_duplicate_alerts(self):
        self.add_event(
            1,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell.exe -EncodedCommand ABC123",
            "duplicate-event",
        )

        first = detect_encoded_powershell(self.db)
        second = detect_encoded_powershell(self.db)

        self.assertEqual(first["inserted"], 1)
        self.assertEqual(second["inserted"], 0)
        self.assertEqual(second["duplicates"], 1)

        count = self.db.execute(
            "SELECT COUNT(*) FROM alerts"
        ).fetchone()[0]

        self.assertEqual(count, 1)


if __name__ == "__main__":
    unittest.main()
