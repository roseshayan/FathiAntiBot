"""Tests for SQLite + JSONL forensic storage and whitelist management."""

from __future__ import annotations

import json
from pathlib import Path

from fathibot.storage import IncidentStore, JoinIncident


def test_incident_store_records_and_queries(tmp_path: Path) -> None:
    store = IncidentStore(
        db_path=tmp_path / "incidents.db",
        jsonl_path=tmp_path / "incidents.jsonl",
        scammer_photos_dir=tmp_path / "photos",
    )

    saved_path = store.save_scammer_photo(999, b"fake-jpeg-bytes")
    assert saved_path.exists()

    clean = JoinIncident(
        timestamp_utc="2026-12-04T12:00:00+00:00",
        chat_id=-100123,
        chat_title="Test Group",
        user_id=101,
        username="normal_user",
        first_name="Reza",
        last_name="",
        full_name="Reza",
        normalized_name="reza",
        bio=None,
        name_score=0.2,
        name_matched=False,
        matched_target_name="Ali Fathi",
        photo_distance=30,
        photo_matched=False,
        matched_photo_name="admin.jpg",
        is_impersonator=False,
        action_taken="allowed",
    )
    store.record_event(clean)

    scammer = JoinIncident(
        timestamp_utc="2026-12-04T12:05:00+00:00",
        chat_id=-100123,
        chat_title="Test Group",
        user_id=999,
        username="fathi_support",
        first_name="Ali",
        last_name="Fathi",
        full_name="Ali Fathi",
        normalized_name="ali fathi",
        bio="DM me",
        name_score=1.0,
        name_matched=True,
        matched_target_name="Ali Fathi",
        photo_distance=0,
        photo_matched=True,
        matched_photo_name="admin.jpg",
        is_impersonator=True,
        action_taken="ban",
        saved_photo_path=str(saved_path),
    )
    store.record_event(scammer)

    stats = store.get_stats()
    assert stats["total_checks"] == 2
    assert stats["total_impersonators"] == 1

    incidents = store.get_recent_incidents(limit=10, only_impersonators=True)
    assert len(incidents) == 1
    assert incidents[0]["user_id"] == 999
    assert incidents[0]["bio"] == "DM me"

    lines = (tmp_path / "incidents.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["user_id"] == 999
    assert payload["action_taken"] == "ban"


def test_whitelist_persistence(tmp_path: Path) -> None:
    store = IncidentStore(
        db_path=tmp_path / "incidents.db",
        jsonl_path=tmp_path / "incidents.jsonl",
        scammer_photos_dir=tmp_path / "photos",
    )
    store.add_whitelist(555)
    assert 555 in store.get_whitelist()
    store.remove_whitelist(555)
    assert 555 not in store.get_whitelist()
