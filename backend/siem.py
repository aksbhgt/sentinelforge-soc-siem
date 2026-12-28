#!/usr/bin/env python3
"""SentinelForge lightweight SIEM ingestion engine."""

import argparse
import hashlib
import json
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "data" / "sentinelforge.db"


SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uid TEXT NOT NULL UNIQUE,
    source_file TEXT NOT NULL,
    timestamp TEXT,
    event_id INTEGER,
    provider TEXT,
    channel TEXT,
    computer TEXT,
    username TEXT,
    process_name TEXT,
    parent_process TEXT,
    command_line TEXT,
    severity TEXT NOT NULL DEFAULT 'informational',
    event_data TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_event_id ON events(event_id);
CREATE INDEX IF NOT EXISTS idx_events_computer ON events(computer);
CREATE INDEX IF NOT EXISTS idx_events_provider ON events(provider);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_uid TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    source_event_id INTEGER,
    mitre_technique TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(source_event_id) REFERENCES events(id)
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    analyst_notes TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def connect(db_path=DB_PATH):
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(db_path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript(SCHEMA)
    return db


def value(data, *keys):
    """Return the first non-empty event field."""
    for key in keys:
        item = data.get(key)
        if item not in (None, "", "-"):
            return str(item)
    return None


def normalize(event, source_file):
    event = event.get("Event", event)
    system = event.get("System") or {}
    data = event.get("EventData") or {}

    if not isinstance(system, dict) or not isinstance(data, dict):
        raise ValueError("Invalid Windows event structure")

    provider_info = system.get("Provider_attributes") or {}

    timestamp_info = system.get("TimeCreated_attributes") or {}

    timestamp = (
        timestamp_info.get("SystemTime")
        or value(data, "UtcTime")
    )

    event_id = system.get("EventID")

    record_id = system.get("EventRecordID")

    identity = {
        "source": source_file,
        "channel": system.get("Channel"),
        "record_id": record_id,
        "event_id": event_id,
        "timestamp": timestamp,
    }

    event_uid = hashlib.sha256(
        json.dumps(identity, sort_keys=True).encode()
    ).hexdigest()

    username = value(
        data,
        "TargetUserName",
        "SubjectUserName",
        "User",
        "UserName",
    )

    process = value(
        data,
        "NewProcessName",
        "Image",
        "ProcessName",
        "Process",
    )

    parent = value(
        data,
        "ParentProcessName",
        "ParentImage",
    )

    command_line = value(
        data,
        "CommandLine",
        "ScriptBlockText",
    )

    return {
        "event_uid": event_uid,
        "source_file": source_file,
        "timestamp": timestamp,
        "event_id": int(event_id) if event_id is not None else None,
        "provider": provider_info.get("Name"),
        "channel": system.get("Channel"),
        "computer": system.get("Computer"),
        "username": username,
        "process_name": process,
        "parent_process": parent,
        "command_line": command_line,
        "severity": "informational",
        "event_data": json.dumps(data, sort_keys=True),
        "raw_json": json.dumps(event, sort_keys=True),
        "ingested_at": datetime.now(timezone.utc).isoformat(),
    }


def ingest_file(db, path):
    path = Path(path)
    records = json.loads(path.read_text(encoding="utf-8"))

    if not isinstance(records, list):
        raise ValueError(f"{path.name}: expected a JSON array")

    inserted = 0
    skipped = 0
    errors = 0

    for record in records:
        try:
            item = normalize(record, path.name)

            columns = ", ".join(item.keys())
            placeholders = ", ".join("?" for _ in item)

            cursor = db.execute(
                f"INSERT OR IGNORE INTO events ({columns}) "
                f"VALUES ({placeholders})",
                tuple(item.values()),
            )

            if cursor.rowcount:
                inserted += 1
            else:
                skipped += 1

        except (ValueError, TypeError, KeyError) as exc:
            errors += 1
            print(f"[WARN] Skipping invalid event: {exc}")

    db.commit()

    return inserted, skipped, errors


def stats(db):
    total = db.execute(
        "SELECT COUNT(*) FROM events"
    ).fetchone()[0]

    alerts = db.execute(
        "SELECT COUNT(*) FROM alerts"
    ).fetchone()[0]

    incidents = db.execute(
        "SELECT COUNT(*) FROM incidents"
    ).fetchone()[0]

    print("\n========== SENTINELFORGE SIEM ==========")
    print(f"Total events:    {total}")
    print(f"Total alerts:    {alerts}")
    print(f"Total incidents: {incidents}")

    print("\nEvents by provider:")

    rows = db.execute("""
        SELECT COALESCE(provider, 'Unknown'), COUNT(*)
        FROM events
        GROUP BY provider
        ORDER BY COUNT(*) DESC
    """)

    for row in rows:
        print(f"  {row[0]}: {row[1]}")

    print("\nEvents by Event ID:")

    rows = db.execute("""
        SELECT event_id, COUNT(*)
        FROM events
        GROUP BY event_id
        ORDER BY COUNT(*) DESC
        LIMIT 15
    """)

    for row in rows:
        print(f"  Event {row[0]}: {row[1]}")


def main():
    parser = argparse.ArgumentParser(
        description="SentinelForge SIEM ingestion engine"
    )

    sub = parser.add_subparsers(dest="command", required=True)

    ingest = sub.add_parser("ingest")
    ingest.add_argument("files", nargs="+")

    sub.add_parser("stats")

    args = parser.parse_args()

    db = connect()

    try:
        if args.command == "ingest":
            for filename in args.files:
                inserted, skipped, errors = ingest_file(
                    db, filename
                )

                print(f"\nSource: {filename}")
                print(f"Inserted: {inserted}")
                print(f"Duplicates: {skipped}")
                print(f"Errors: {errors}")

        elif args.command == "stats":
            stats(db)

    finally:
        db.close()


if __name__ == "__main__":
    main()
