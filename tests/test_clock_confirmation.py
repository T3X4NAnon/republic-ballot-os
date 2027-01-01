"""Opening clock confirmation, sealed poll-worker names, monotonic audit, and closing lock."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from crypto.audit_log import AuditLog, verify_chain
from crypto.sealed_audit import inspect_sealed_envelope
from crypto.verify_bundle import inspect_bundle_poll_workers, verify_bundle
from tabulator.clock import inspect_clock, set_clock_adjuster_for_tests, set_wall_clock_for_tests
from tabulator.session import PrecinctSession, SessionError
from ui.app import KIOSK_TOKEN, app, session as kiosk_session

OPEN_1 = "Morgan Ellis"
OPEN_2 = "Riley Chen"
CLOSE_1 = "Sam Patel"
CLOSE_2 = "Casey Nguyen"


@pytest.fixture(autouse=True)
def _restore_clock():
    yield
    set_wall_clock_for_tests(None)
    set_clock_adjuster_for_tests(None)


def _client() -> TestClient:
    kiosk_session.reset()
    client = TestClient(app, base_url="http://127.0.0.1:8080")
    client.headers.update({"Authorization": f"Bearer {KIOSK_TOKEN}"})
    return client


def test_open_requires_two_distinct_full_names(tmp_path):
    session = PrecinctSession(work_dir=tmp_path / "session")
    with pytest.raises(SessionError, match="confirm the date and time"):
        session.open_precinct()
    with pytest.raises(SessionError, match="first name and a last name"):
        session.confirm_opening_clock("Morgan", "Riley Chen")
    with pytest.raises(SessionError, match="Two different poll workers"):
        session.confirm_opening_clock("Morgan Ellis", "Morgan Ellis")
    snapshot = session.confirm_opening_clock(OPEN_1, OPEN_2)
    assert snapshot["clock"]["confirmed"] is True
    assert OPEN_1 not in json.dumps(snapshot)
    assert OPEN_2 not in json.dumps(snapshot)
    opened = session.open_precinct()
    assert opened["state"] == "open"
    assert opened["clock"]["pill_kind"] == "ok"


def test_opening_names_are_sealed_and_absent_from_zero_tape(tmp_path):
    session = PrecinctSession(work_dir=tmp_path / "session")
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    session.open_precinct()
    tape = session.zero_tape
    assert OPEN_1 not in tape
    assert OPEN_2 not in tape
    assert "Poll Worker 1 Initials: ______  Signature: ________________" in tape
    assert "Poll Worker 2 Initials: ______  Signature: ________________" in tape
    assert "VALIDATED OPENING DATE AND TIME" in tape
    events = [record["event"] for record in session.audit.records]
    assert "clock_confirmed" in events
    confirmed = next(record for record in session.audit.records if record["event"] == "clock_confirmed")
    assert OPEN_1 not in json.dumps(confirmed)
    recovered = inspect_sealed_envelope(session.opening_seal)
    assert recovered["worker_1_full_name"] == OPEN_1
    assert recovered["worker_2_full_name"] == OPEN_2
    assert confirmed["payload"]["sealed_envelope_sha3_256"] == session.opening_confirmation_hash


def test_clock_adjustment_logs_old_and_new_times(tmp_path):
    session = PrecinctSession(work_dir=tmp_path / "session")
    seen = {}

    def fake_set(target):
        seen["target"] = target
        set_wall_clock_for_tests(lambda: target)
        return {
            "system_clock_set": True,
            "hardware_clock_synced": True,
            "new_wall_time": target.isoformat().replace("+00:00", "Z"),
        }

    set_clock_adjuster_for_tests(fake_set)
    before = session.snapshot()["clock"]["wall_time"]
    session.adjust_clock(year=2026, month=11, day=3, hour=7, minute=15)
    adjusted = next(record for record in session.audit.records if record["event"] == "clock_adjusted")
    assert adjusted["payload"]["old_wall_time"] == before
    assert adjusted["payload"]["new_wall_time"].startswith("2026-11-03T07:15")
    assert seen["target"].year == 2026


def test_clock_regression_is_recorded_and_requires_review(tmp_path):
    data_dir = tmp_path / "rbo-data"
    data_dir.mkdir()
    future = (datetime.now(timezone.utc) + timedelta(days=2)).replace(microsecond=0)
    (data_dir / "clock_seal.json").write_text(
        json.dumps({"last_wall_time": future.isoformat().replace("+00:00", "Z")}),
        encoding="utf-8",
    )
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    events = [record["event"] for record in session.audit.records]
    assert "CLOCK_REGRESSION" in events
    snapshot = session.snapshot()
    assert snapshot["clock"]["needs_review"] is True
    assert snapshot["clock"]["pill_kind"] == "warn"
    assert "set backward" in snapshot["clock"]["pill"]
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    reviewed = session.snapshot()
    assert reviewed["clock"]["needs_review"] is False
    assert reviewed["clock"]["confirmed"] is True
    session.open_precinct()
    assert session.state == "open"


def test_monotonic_sequence_and_hash_chain():
    log = AuditLog()
    first = log.record("boot_clock_check", {"wall_time": "2026-11-03T12:00:00Z"})
    second = log.record("clock_confirmed", {"worker_count": 2})
    third = log.record("precinct_open", {"precinct_id": "PCT-001"})
    assert first["seq"] == 0
    assert second["seq"] == 1
    assert third["seq"] == 2
    assert first["monotonic_ns"] < second["monotonic_ns"] < third["monotonic_ns"]
    ok, detail = log.verify()
    assert ok, detail
    records = log.records
    records[1]["monotonic_ns"] = records[0]["monotonic_ns"]
    broken, message = verify_chain("audit", records)
    assert broken is False
    assert "monotonic" in message


def test_closing_allows_different_workers_and_locks_tally(tmp_path, mock_sane_scanner):
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=tmp_path / "rbo-data")
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    session.open_precinct()
    session.scan_ballot()
    with pytest.raises(SessionError, match="Two different poll workers"):
        session.close_precinct(CLOSE_1, CLOSE_1)
    snapshot = session.close_precinct(CLOSE_1, CLOSE_2)
    assert snapshot["tally_locked"] is True
    assert snapshot["state"] == "closed-exported"
    tape = session.closing_tape
    for name in (OPEN_1, OPEN_2, CLOSE_1, CLOSE_2):
        assert name not in tape
        assert name not in session.zero_tape
    assert "Poll Worker 1 Initials: ______  Signature: ________________" in tape
    assert "Root hash" in tape
    assert "VALIDATED OPENING AND CLOSING TIMES" in tape
    with pytest.raises(SessionError, match="locked"):
        session.scan_ballot()
    bundle = session.export_bundle()
    report = verify_bundle(bundle)
    assert report["ok"], report
    recovered = inspect_bundle_poll_workers(bundle)
    assert recovered["opening"]["worker_1_full_name"] == OPEN_1
    assert recovered["opening"]["worker_2_full_name"] == OPEN_2
    assert recovered["closing"]["worker_1_full_name"] == CLOSE_1
    assert recovered["closing"]["worker_2_full_name"] == CLOSE_2
    public = json.dumps(bundle["payload"]["audit_log"])
    for name in (OPEN_1, OPEN_2, CLOSE_1, CLOSE_2):
        assert name not in public
    locked = Path(session.part_dir) / "TALLY_LOCKED"
    assert locked.is_file()


def test_kiosk_clock_confirm_hides_names_and_close_requires_workers(mock_sane_scanner):
    client = _client()
    home = client.get("/")
    assert "Please read this before you type your name" in home.text
    assert "official election audit, recount, or legal investigation" in home.text
    assert "criminal prosecution" in home.text
    assert "do not have to be the same people who opened the polls" in home.text

    status = client.get("/api/status").json()
    assert status["session"]["clock"]["pending"] is True
    assert status["session"]["clock"]["pill_kind"] == "warn"

    blocked = client.post("/api/open")
    assert blocked.status_code == 409

    confirmed = client.post("/api/clock/confirm", json={"worker_1": OPEN_1, "worker_2": OPEN_2})
    assert confirmed.status_code == 200
    body = confirmed.json()
    assert OPEN_1 not in json.dumps(body)
    assert OPEN_2 not in json.dumps(body)
    assert body["clock"]["confirmed"] is True

    opened = client.post("/api/open")
    assert opened.status_code == 200
    assert OPEN_1 not in opened.json()["zero_tape"]
    scan = client.post("/api/scan")
    assert scan.status_code == 200

    missing = client.post("/api/close", json={"worker_1": "", "worker_2": CLOSE_2})
    assert missing.status_code == 409
    closed = client.post("/api/close", json={"worker_1": CLOSE_1, "worker_2": CLOSE_2})
    assert closed.status_code == 200
    closing_tape = closed.json()["closing_tape"]
    for name in (OPEN_1, OPEN_2, CLOSE_1, CLOSE_2):
        assert name not in closing_tape
    locked_scan = client.post("/api/scan")
    assert locked_scan.status_code == 409
    assert "locked" in locked_scan.json()["detail"]


def test_inspect_clock_window_and_regression(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    report = inspect_clock(data_dir)
    assert "now_plain" in report
    past = datetime(2020, 1, 1, tzinfo=timezone.utc)
    set_wall_clock_for_tests(lambda: past)
    out = inspect_clock(data_dir)
    assert out["ok"] is False
    assert any(item["event"] == "CLOCK_OUT_OF_WINDOW" for item in out["anomalies"])
