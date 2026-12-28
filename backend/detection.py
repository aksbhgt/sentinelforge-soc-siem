#!/usr/bin/env python3
"""SentinelForge rule-based detection engine."""

import argparse
import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone

from backend.siem import connect


RULE_ID = "SF-001"
RULE_TITLE = "Suspicious PowerShell Encoded Command"
RULE_DESCRIPTION = (
    "A PowerShell process was created with an encoded-command argument. "
    "This execution pattern can conceal script contents and requires investigation."
)
RULE_SEVERITY = "high"
MITRE_TECHNIQUE = "T1059.001"

POWERSHELL_PATTERN = re.compile(
    r"(?:^|[\\/\"'\s])(?:powershell|pwsh)(?:\.exe)?(?=$|[\"'\s])",
    re.IGNORECASE,
)

ENCODED_FLAG_PATTERN = re.compile(
    r"(?:^|\s)-(?:encodedcommand|enc)(?=\s|:|$)",
    re.IGNORECASE,
)


def detect_encoded_powershell(db):
    """Detect encoded PowerShell process creation events."""

    rows = db.execute("""
        SELECT id, event_uid, event_id, process_name, command_line,
               event_data, username, timestamp
        FROM events
        WHERE event_id = 1
          AND command_line IS NOT NULL
    """).fetchall()

    inserted = 0
    matched = 0
    skipped = 0

    for row in rows:
        command = row["command_line"]

        if not POWERSHELL_PATTERN.search(row["process_name"] or ""):
            continue

        if not ENCODED_FLAG_PATTERN.search(command):
            continue

        matched += 1

        alert_uid = hashlib.sha256(
            f"{RULE_ID}:{row['event_uid']}".encode("utf-8")
        ).hexdigest()

        description = (
            f"{RULE_DESCRIPTION} "
            f"User: {row['username'] or 'Unknown'}. "
            f"Event timestamp: {row['timestamp'] or 'Unknown'}. "
            f"Source event database ID: {row['id']}."
        )

        cursor = db.execute("""
            INSERT OR IGNORE INTO alerts (
                alert_uid,
                title,
                description,
                severity,
                status,
                source_event_id,
                mitre_technique,
                created_at
            )
            VALUES (?, ?, ?, ?, 'open', ?, ?, ?)
        """, (
            alert_uid,
            RULE_TITLE,
            description,
            RULE_SEVERITY,
            row["id"],
            MITRE_TECHNIQUE,
            datetime.now(timezone.utc).isoformat(),
        ))

        if cursor.rowcount:
            inserted += 1
        else:
            skipped += 1

    db.commit()

    return {
        "scanned": len(rows),
        "matched": matched,
        "inserted": inserted,
        "duplicates": skipped,
    }



def detect_admin_group_changes(db):
    """Detect additions to the local Administrators group."""

    rows = db.execute("""
        SELECT id, event_uid, event_data, timestamp
        FROM events
        WHERE event_id = 4732
    """).fetchall()

    inserted = 0
    matched = 0
    duplicates = 0

    for row in rows:
        try:
            data = json.loads(row["event_data"])
        except (TypeError, json.JSONDecodeError):
            continue

        if data.get("TargetSid") != "S-1-5-32-544":
            continue

        matched += 1

        initiator = data.get("SubjectUserName") or "Unknown"
        member_sid = data.get("MemberSid") or "Unknown"

        alert_uid = hashlib.sha256(
            f"SF-002:{row['event_uid']}".encode("utf-8")
        ).hexdigest()

        description = (
            "A member was added to the local Administrators group. "
            "Review whether this membership change was authorized. "
            f"Initiating account: {initiator}. "
            f"Member SID: {member_sid}. "
            f"Event timestamp: {row['timestamp'] or 'Unknown'}. "
            f"Source event database ID: {row['id']}."
        )

        cursor = db.execute("""
            INSERT OR IGNORE INTO alerts (
                alert_uid, title, description, severity, status,
                source_event_id, mitre_technique, created_at
            )
            VALUES (?, ?, ?, 'medium', 'open', ?, 'T1098.007', ?)
        """, (
            alert_uid,
            "Local Administrators Group Membership Changed",
            description,
            row["id"],
            datetime.now(timezone.utc).isoformat(),
        ))

        if cursor.rowcount:
            inserted += 1
        else:
            duplicates += 1

    db.commit()

    return {
        "scanned": len(rows),
        "matched": matched,
        "inserted": inserted,
        "duplicates": duplicates,
    }


def main():
    parser = argparse.ArgumentParser(
        description="SentinelForge detection engine"
    )
    parser.add_argument(
        "command",
        choices=["run"],
        help="Run enabled detection rules",
    )
    args = parser.parse_args()

    db = connect()

    try:
        result = detect_encoded_powershell(db)
        admin_result = detect_admin_group_changes(db)

        print("\n========== SENTINELFORGE DETECTION ==========")
        print(f"Rule: {RULE_ID} - {RULE_TITLE}")
        print(f"Events scanned: {result['scanned']}")
        print(f"Matches: {result['matched']}")
        print(f"New alerts: {result['inserted']}")
        print(f"Duplicate alerts skipped: {result['duplicates']}")

        print("\nRule: SF-002 - Local Administrators Group Membership Changed")
        print(f"Events scanned: {admin_result['scanned']}")
        print(f"Matches: {admin_result['matched']}")
        print(f"New alerts: {admin_result['inserted']}")
        print(f"Duplicate alerts skipped: {admin_result['duplicates']}")

    finally:
        db.close()


if __name__ == "__main__":
    main()
