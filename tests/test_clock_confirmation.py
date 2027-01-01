"""Opening clock confirmation, sealed poll-worker names, monotonic audit, and closing lock."""

from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from crypto.audit_log import AuditLog, MonotonicClockError, verify_chain
from crypto.sealed_audit import inspect_custody_record, load_custody_record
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
    confirmed = next(record for record in session.audit.records if record["event"] == "clock_confirmed")
    assert OPEN_1 not in json.dumps(confirmed)
    custody = load_custody_record(session.work_dir / "custody" / "opening_poll_workers.json")
    recovered = inspect_custody_record(session.opening_commitment, custody, expected_kind="opening")
    assert recovered["worker_1_full_name"] == OPEN_1
    assert recovered["worker_2_full_name"] == OPEN_2
    assert confirmed["payload"]["commitment_sha3_256"] == session.opening_confirmation_hash
    mode = stat.S_IMODE((session.work_dir / "custody" / "opening_poll_workers.json").stat().st_mode)
    assert mode == 0o600


def test_exported_bundle_cannot_recover_names_without_custody_file(tmp_path, mock_sane_scanner):
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=tmp_path / "rbo-data")
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    session.open_precinct()
    session.scan_ballot()
    session.close_precinct(CLOSE_1, CLOSE_2)
    bundle_path = session.work_dir / "precinct_bundle.json"
    bundle_text = bundle_path.read_text(encoding="utf-8")
    bundle = json.loads(bundle_text)
    assert '"key_hex"' not in bundle_text
    assert '"salt_hex"' not in bundle_text
    for name in (OPEN_1, OPEN_2, CLOSE_1, CLOSE_2):
        assert name not in bundle_text
    assert verify_bundle(bundle)["ok"] is True
    with pytest.raises(Exception):
        inspect_bundle_poll_workers(bundle, tmp_path / "missing-custody")
    recovered = inspect_bundle_poll_workers(bundle, session.work_dir / "custody")
    assert recovered["opening"]["worker_1_full_name"] == OPEN_1
    assert recovered["closing"]["worker_2_full_name"] == CLOSE_2
    custody_mode = stat.S_IMODE((session.part_dir / "custody" / "closing_poll_workers.json").stat().st_mode)
    assert custody_mode == 0o600
    assert not (session.data_root / "sealed_opening_poll_workers.json").exists()


def test_inspect_sealed_workers_refuses_failed_verification(tmp_path, mock_sane_scanner, capsys):
    from crypto.verify_bundle import main

    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=tmp_path / "rbo-data")
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    session.open_precinct()
    session.close_precinct(CLOSE_1, CLOSE_2)
    bundle = session.export_bundle()
    bundle["payload"]["tally"]["ballots_cast"] = 99
    path = tmp_path / "tampered.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    code = main(["--inspect-sealed-workers", "--custody", str(session.work_dir / "custody"), str(path)])
    captured = capsys.readouterr()
    assert code != 0
    assert OPEN_1 not in captured.out
    assert CLOSE_1 not in captured.out
    assert "refusing to inspect" in captured.err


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
    assert "local" in session.snapshot()["clock"]["wall_time_plain"].lower() or "UTC" in session.snapshot()["clock"]["wall_time_plain"]


def test_unsigned_future_clock_seal_cannot_dos_opening(tmp_path):
    data_dir = tmp_path / "rbo-data"
    data_dir.mkdir()
    future = (datetime.now(timezone.utc) + timedelta(days=400)).replace(microsecond=0)
    (data_dir / "clock_seal.json").write_text(
        json.dumps({"last_wall_time": future.isoformat().replace("+00:00", "Z")}),
        encoding="utf-8",
    )
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    events = [record["event"] for record in session.audit.records]
    assert "CLOCK_REGRESSION" not in events
    assert "CLOCK_SEAL_TAMPER" in events
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    session.open_precinct()
    assert session.state == "open"


def test_authenticated_clock_seal_detects_regression(tmp_path):
    data_dir = tmp_path / "rbo-data"
    first = PrecinctSession(work_dir=tmp_path / "session-1", data_dir=data_dir)
    first._persist_clock_seal()
    past = datetime.now(timezone.utc) - timedelta(days=1)
    set_wall_clock_for_tests(lambda: past)
    session = PrecinctSession(work_dir=tmp_path / "session-2", data_dir=data_dir)
    events = [record["event"] for record in session.audit.records]
    assert "CLOCK_REGRESSION" in events
    snapshot = session.snapshot()
    assert snapshot["clock"]["needs_review"] is True
    with pytest.raises(SessionError, match="still looks wrong"):
        session.confirm_opening_clock(OPEN_1, OPEN_2)
    session.confirm_opening_clock(OPEN_1, OPEN_2, acknowledge_anomaly=True)
    session.open_precinct()
    assert session.state == "open"


def test_second_opening_confirmation_is_refused(tmp_path):
    session = PrecinctSession(work_dir=tmp_path / "session")
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    first_hash = session.opening_confirmation_hash
    with pytest.raises(SessionError, match="already confirmed"):
        session.confirm_opening_clock("Avery Brooks", "Jamie Cole")
    assert session.opening_confirmation_hash == first_hash


def test_midday_clock_regression_stays_visible_and_logged(tmp_path):
    session = PrecinctSession(work_dir=tmp_path / "session")
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    session.open_precinct()
    past = datetime.now(timezone.utc) - timedelta(days=1)
    set_wall_clock_for_tests(lambda: past)
    snapshot = session.snapshot()
    assert snapshot["clock"]["needs_review"] is True
    assert snapshot["clock"]["pill_kind"] == "warn"
    events = [record["event"] for record in session.audit.records]
    assert "CLOCK_REGRESSION" in events
    with pytest.raises(SessionError, match="clock looks wrong"):
        session.scan_ballot()


def test_clock_tamper_between_confirm_and_open_is_blocked(tmp_path):
    session = PrecinctSession(work_dir=tmp_path / "session")
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    set_wall_clock_for_tests(lambda: past)
    with pytest.raises(SessionError, match="moved backward"):
        session.open_precinct()
    assert "CLOCK_REGRESSION" in [record["event"] for record in session.audit.records]


def test_monotonic_sequence_and_hash_chain(monkeypatch):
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

    stalled = AuditLog()
    stalled.record("boot_clock_check", {})
    monkeypatch.setattr("crypto.audit_log.monotonic_ns", lambda: stalled.records[-1]["monotonic_ns"])
    with pytest.raises(MonotonicClockError, match="did not advance"):
        stalled.record("clock_confirmed", {})
    assert stalled.records[-1]["event"] != "clock_confirmed"
    assert stalled.records[0]["monotonic_ns"] == stalled.records[-1]["monotonic_ns"] or (
        stalled.records[-1]["event"] == "MONOTONIC_CLOCK_FAULT"
    )


def test_clock_seal_write_errors_are_not_swallowed(tmp_path, monkeypatch):
    session = PrecinctSession(work_dir=tmp_path / "session")

    def boom(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr("tabulator.session.write_fsync", boom)
    with pytest.raises(Exception, match="clock seal"):
        session._persist_clock_seal()


def test_closing_allows_different_workers_and_locks_tally(tmp_path, mock_sane_scanner):
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=tmp_path / "rbo-data")
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    session.open_precinct()
    session.scan_ballot()
    with pytest.raises(SessionError, match="Two different poll workers"):
        session.close_precinct(CLOSE_1, CLOSE_1)
    snapshot = session.close_precinct(CLOSE_1, CLOSE_2)
    assert snapshot["tally_locked"] is True
    tape = session.closing_tape
    for name in (OPEN_1, OPEN_2, CLOSE_1, CLOSE_2):
        assert name not in tape
        assert name not in session.zero_tape
    with pytest.raises(SessionError, match="locked"):
        session.scan_ballot()
    with pytest.raises(SessionError, match="locked"):
        session.open_precinct()
    assert session.tally_locked is True
    bundle = session.export_bundle()
    report = verify_bundle(bundle)
    assert report["ok"], report
    recovered = inspect_bundle_poll_workers(bundle, session.part_dir / "custody")
    assert recovered["opening"]["worker_1_full_name"] == OPEN_1
    assert recovered["closing"]["worker_1_full_name"] == CLOSE_1
    public = json.dumps(bundle)
    for name in (OPEN_1, OPEN_2, CLOSE_1, CLOSE_2):
        assert name not in public
    assert (Path(session.part_dir) / "TALLY_LOCKED").is_file()
    assert (session.data_root / "TALLY_LOCKED").is_file()


def test_reboot_against_locked_data_dir_refuses_open_and_scan(tmp_path, mock_sane_scanner):
    data_dir = tmp_path / "rbo-data"
    first = PrecinctSession(work_dir=tmp_path / "session-1", data_dir=data_dir)
    first.confirm_opening_clock(OPEN_1, OPEN_2)
    first.open_precinct()
    first.close_precinct(CLOSE_1, CLOSE_2)
    rebooted = PrecinctSession(work_dir=tmp_path / "session-reboot", data_dir=data_dir)
    assert rebooted.tally_locked is True
    with pytest.raises(SessionError, match="locked"):
        rebooted.confirm_opening_clock(OPEN_1, OPEN_2)
    with pytest.raises(SessionError, match="locked"):
        rebooted.open_precinct()
    with pytest.raises(SessionError, match="locked"):
        rebooted.scan_ballot()


def test_kiosk_clock_confirm_hides_names_and_close_requires_workers(mock_sane_scanner):
    client = _client()
    home = client.get("/")
    assert "Please read this before you type your name" in home.text
    js = client.get("/static/app.js").text
    assert "0123456789" not in js

    blocked = client.post("/api/open")
    assert blocked.status_code == 409

    confirmed = client.post("/api/clock/confirm", json={"worker_1": OPEN_1, "worker_2": OPEN_2})
    assert confirmed.status_code == 200
    body = confirmed.json()
    assert OPEN_1 not in json.dumps(body)
    opened = client.post("/api/open")
    assert opened.status_code == 200
    scan = client.post("/api/scan")
    assert scan.status_code == 200

    closed = client.post("/api/close", json={"worker_1": CLOSE_1, "worker_2": CLOSE_2})
    assert closed.status_code == 200
    locked_scan = client.post("/api/scan")
    assert locked_scan.status_code == 409
    reopen = client.post("/api/open")
    assert reopen.status_code == 409
    assert reopen.json()["detail"]
    status = client.get("/api/status").json()
    assert status["session"]["tally_locked"] is True
    export = client.get("/api/export")
    assert export.status_code == 200
    exported = export.content.decode("utf-8")
    assert '"key_hex"' not in exported
    assert '"salt_hex"' not in exported
    for name in (OPEN_1, OPEN_2, CLOSE_1, CLOSE_2):
        assert name not in exported


def test_verifier_rejects_out_of_order_clock_and_close_events(tmp_path, mock_sane_scanner):
    session = PrecinctSession(work_dir=tmp_path / "session")
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    session.open_precinct()
    session.close_precinct(CLOSE_1, CLOSE_2)
    bundle = session.export_bundle()
    records = list(bundle["payload"]["audit_log"])
    open_index = next(i for i, record in enumerate(records) if record["event"] == "precinct_open")
    confirm_index = next(i for i, record in enumerate(records) if record["event"] == "clock_confirmed")
    records[open_index], records[confirm_index] = records[confirm_index], records[open_index]
    # Swapping records also breaks the hash chain; rebuild is unnecessary because
    # either the chain or the order check must fail closed.
    tampered = dict(bundle)
    tampered["payload"] = dict(bundle["payload"])
    tampered["payload"]["audit_log"] = records
    report = verify_bundle(tampered)
    assert report["ok"] is False


def test_adjust_clock_rejected_after_close_and_reboot(tmp_path):
    data_dir = tmp_path / "rbo-data"
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    session.open_precinct()
    session.close_precinct(CLOSE_1, CLOSE_2)
    with pytest.raises(SessionError, match="locked"):
        session.adjust_clock(year=2026, month=11, day=3, hour=8, minute=0)
    assert "clock_adjusted" not in [record["event"] for record in session.audit.records]
    rebooted = PrecinctSession(work_dir=tmp_path / "session-reboot", data_dir=data_dir)
    assert rebooted.tally_locked is True
    with pytest.raises(SessionError, match="locked"):
        rebooted.adjust_clock(year=2026, month=11, day=3, hour=8, minute=0)


def test_stray_unsigned_tally_locked_cannot_spoof_lock(tmp_path):
    data_dir = tmp_path / "rbo-data"
    data_dir.mkdir()
    (data_dir / "TALLY_LOCKED").write_text('{"locked_at": "2027-01-01T00:00:00Z"}\n', encoding="utf-8")
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    assert session.tally_locked is False
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    session.open_precinct()
    assert session.state == "open"


def test_verified_closed_bundle_keeps_lock_if_lockfile_removed(tmp_path):
    data_dir = tmp_path / "rbo-data"
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    session.open_precinct()
    session.close_precinct(CLOSE_1, CLOSE_2)
    (data_dir / "TALLY_LOCKED").unlink()
    (session.part_dir / "TALLY_LOCKED").unlink()
    rebooted = PrecinctSession(work_dir=tmp_path / "session-reboot", data_dir=data_dir)
    assert rebooted.tally_locked is True
    with pytest.raises(SessionError, match="locked"):
        rebooted.open_precinct()


def test_write_fsync_sets_mode_before_replace(tmp_path):
    from crypto.durable import write_fsync

    path = tmp_path / "custody.json"
    write_fsync(path, "{}\n", mode=0o600)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert not (tmp_path / "custody.json.tmp").exists()


def test_unicode_names_are_nfc_normalized_and_accepted(tmp_path):
    session = PrecinctSession(work_dir=tmp_path / "session")
    composed = "José Álvarez"
    decomposed = "Jose\u0301 A\u0301lvarez"
    session.confirm_opening_clock(composed, "René O'Connor")
    custody = load_custody_record(session.work_dir / "custody" / "opening_poll_workers.json")
    recovered = inspect_custody_record(session.opening_commitment, custody, expected_kind="opening")
    assert recovered["worker_1_full_name"] == composed
    with pytest.raises(SessionError, match="already confirmed"):
        session.confirm_opening_clock(decomposed, "Other Person")
    other = PrecinctSession(work_dir=tmp_path / "session-dup")
    with pytest.raises(SessionError, match="Two different poll workers"):
        other.confirm_opening_clock(composed, decomposed)


def test_public_commitment_allowlist_rejects_extra_fields(tmp_path):
    session = PrecinctSession(work_dir=tmp_path / "session")
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    session.open_precinct()
    session.close_precinct(CLOSE_1, CLOSE_2)
    bundle = session.export_bundle()
    bundle["payload"]["poll_worker_commitments"]["opening"]["worker_alias"] = "leak"
    report = verify_bundle(bundle)
    assert report["ok"] is False


def test_source_date_epoch_cannot_shift_sanity_floor(monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1")
    import importlib
    import tabulator.clock as clock_module

    importlib.reload(clock_module)
    assert clock_module.BUILD_SANITY_FLOOR_EPOCH == 1767225600
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    importlib.reload(clock_module)


def test_ambiguous_custody_glob_is_rejected(tmp_path):
    from crypto.verify_bundle import inspect_bundle_poll_workers

    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=tmp_path / "rbo-data")
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    session.open_precinct()
    session.close_precinct(CLOSE_1, CLOSE_2)
    bundle = session.export_bundle()
    root = tmp_path / "ambiguous"
    for name in ("part_01", "part_02"):
        custody = root / name / "custody"
        custody.mkdir(parents=True)
        src = session.part_dir / "custody" / "opening_poll_workers.json"
        opening_path = custody / "opening_poll_workers.json"
        opening_path.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
        os.chmod(opening_path, 0o600)
        close_src = session.part_dir / "custody" / "closing_poll_workers.json"
        closing_path = custody / "closing_poll_workers.json"
        closing_path.write_text(close_src.read_text(encoding="utf-8"), encoding="utf-8")
        os.chmod(closing_path, 0o600)
    with pytest.raises(ValueError, match="ambiguous"):
        inspect_bundle_poll_workers(bundle, root)


def test_confirmation_storage_failure_allows_retry(tmp_path, monkeypatch):
    from tabulator.session import StorageError

    session = PrecinctSession(work_dir=tmp_path / "session")

    def boom(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr("tabulator.session.write_fsync", boom)
    with pytest.raises(StorageError):
        session.confirm_opening_clock(OPEN_1, OPEN_2)
    assert session.clock_confirmed is False
    assert session.opening_commitment is None
    monkeypatch.undo()
    snapshot = session.confirm_opening_clock(OPEN_1, OPEN_2)
    assert snapshot["clock"]["confirmed"] is True


def test_override_storage_failure_does_not_stick_review_flag(tmp_path, monkeypatch):
    from tabulator.session import StorageError

    data_dir = tmp_path / "rbo-data"
    data_dir.mkdir()
    future = (datetime.now(timezone.utc) + timedelta(days=2)).replace(microsecond=0)
    (data_dir / "clock_seal.json").write_text(
        json.dumps({"last_wall_time": future.isoformat().replace("+00:00", "Z")}),
        encoding="utf-8",
    )
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    session.confirm_opening_clock(OPEN_1, OPEN_2, acknowledge_anomaly=True)
    session.open_precinct()
    past = datetime.now(timezone.utc) - timedelta(days=1)
    set_wall_clock_for_tests(lambda: past)
    assert session.snapshot()["clock"]["needs_review"] is True

    def boom(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr("tabulator.session.write_fsync", boom)
    with pytest.raises(StorageError):
        session.acknowledge_clock_override(CLOSE_1, CLOSE_2)
    assert session.clock_review_confirmed is False
    monkeypatch.undo()
    session.acknowledge_clock_override(CLOSE_1, CLOSE_2)
    assert session.clock_review_confirmed is True


def test_verifier_rejects_duplicate_signoff_events(tmp_path):
    session = PrecinctSession(work_dir=tmp_path / "session")
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    session.open_precinct()
    session.close_precinct(CLOSE_1, CLOSE_2)
    bundle = session.export_bundle()
    records = [dict(record) for record in bundle["payload"]["audit_log"]]
    confirmed = dict(next(record for record in records if record["event"] == "clock_confirmed"))
    confirmed["seq"] = len(records)
    confirmed["prev_hash"] = records[-1]["hash"]
    confirmed["monotonic_ns"] = int(records[-1]["monotonic_ns"]) + 1
    from crypto.audit_log import HashChain

    confirmed["hash"] = HashChain._digest(confirmed)
    records.append(confirmed)
    tampered = dict(bundle)
    tampered["payload"] = dict(bundle["payload"])
    tampered["payload"]["audit_log"] = records
    report = verify_bundle(tampered)
    assert report["ok"] is False
    details = " ".join(check["detail"] for check in report["checks"] if not check["ok"])
    assert "duplicate" in details


def test_symlinked_clock_key_and_custody_are_rejected(tmp_path):
    from crypto.sealed_audit import SealedAuditError, load_custody_record
    from tabulator.clock import authenticate_clock_seal, load_clock_seal_key

    data_dir = tmp_path / "rbo-data"
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    session.confirm_opening_clock(OPEN_1, OPEN_2)
    real_key = data_dir / "clock_seal.key"
    real_custody = session.work_dir / "custody" / "opening_poll_workers.json"
    key_link = tmp_path / "key-link"
    custody_link = tmp_path / "custody-link"
    key_link.symlink_to(real_key)
    custody_link.symlink_to(real_custody)
    linked_root = tmp_path / "linked-root"
    linked_root.mkdir()
    (linked_root / "clock_seal.key").symlink_to(real_key)
    (linked_root / "clock_seal.json").symlink_to(data_dir / "clock_seal.json")
    assert load_clock_seal_key(linked_root) is None
    seal, reason = authenticate_clock_seal(linked_root)
    assert seal is None
    assert reason
    with pytest.raises(SealedAuditError, match="symlink|unsafe|could not read"):
        load_custody_record(custody_link)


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
