import json
from pathlib import Path

from crypto.verify_bundle import STATE_FORMAT, verify_path, verify_state
from tabulator.session import PrecinctSession, StorageError


def test_every_ballot_is_durably_snapshotted(tmp_path, mock_sane_scanner):
    data_dir = tmp_path / "rbo-data"
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    session.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    session.open_precinct()
    empty = json.loads((data_dir / "part_01" / "state.json").read_text(encoding="utf-8"))
    assert verify_state(empty)["ok"]
    assert empty["payload"]["tally"]["ballots_cast"] == 0

    for expected in range(1, 6):
        ballot = session.scan_ballot()
        assert ballot["durable"] is True
        assert ballot["accept_message"] == "ACCEPTED — Ballot recorded on RBO_DATA"
        state_path = data_dir / "part_01" / "state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        report = verify_state(state)
        assert report["ok"], report
        assert state["format"] == STATE_FORMAT
        assert len(state["payload"]["cvrs"]) == expected
        assert state["payload"]["tally"]["ballots_cast"] == expected
        recovered = verify_path(data_dir)
        assert recovered["ok"], recovered
        assert recovered["combined_tally"]["ballots_cast"] == expected


def test_write_fsync_failure_does_not_commit_ballot(tmp_path, mock_sane_scanner, monkeypatch):
    data_dir = tmp_path / "rbo-data"
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    session.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    session.open_precinct()
    session.scan_ballot()
    assert len(session.ballots) == 1
    before = session.tally()["ballots_cast"]

    def boom(path, text, encoding="utf-8"):
        raise OSError("RBO_DATA unplugged")

    monkeypatch.setattr("tabulator.session.write_fsync", boom)
    try:
        session.scan_ballot()
        raised = False
    except StorageError as exc:
        raised = True
        assert "not recorded" in str(exc)
    assert raised is True
    assert len(session.ballots) == 1
    assert len(session.cvr_bodies) == 1
    assert session.tally()["ballots_cast"] == before
    state = json.loads((data_dir / "part_01" / "state.json").read_text(encoding="utf-8"))
    assert state["payload"]["tally"]["ballots_cast"] == 1


def test_tmp_files_are_ignored_and_corrupt_state_fails_closed(tmp_path, mock_sane_scanner):
    data_dir = tmp_path / "rbo-data"
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    session.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    session.open_precinct()
    session.scan_ballot()
    part = data_dir / "part_01"
    (part / "state.json.tmp").write_text("{interrupted", encoding="utf-8")
    (part / "bundle.json.tmp").write_text("", encoding="utf-8")
    report = verify_path(data_dir)
    assert report["ok"], report
    assert report["combined_tally"]["ballots_cast"] == 1

    (part / "state.json").write_text("", encoding="utf-8")
    empty = verify_path(data_dir)
    assert empty["ok"] is False
    details = " ".join(check["detail"] for check in empty["parts"][0]["checks"])
    assert "zero-length" in details or "empty" in details

    (part / "state.json").write_text("{not-json", encoding="utf-8")
    corrupt = verify_path(data_dir)
    assert corrupt["ok"] is False
    details = " ".join(check["detail"] for check in corrupt["parts"][0]["checks"])
    assert "corrupt JSON" in details


def test_tampered_state_signature_and_tally_fail_closed(tmp_path, mock_sane_scanner):
    data_dir = tmp_path / "rbo-data"
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    session.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    session.open_precinct()
    session.scan_ballot()
    path = data_dir / "part_01" / "state.json"
    state = json.loads(path.read_text(encoding="utf-8"))
    state["payload"]["tally"]["ballots_cast"] = 99
    path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report = verify_path(data_dir)
    assert report["ok"] is False


def test_close_writes_bundle_and_removes_state(tmp_path, mock_sane_scanner):
    data_dir = tmp_path / "rbo-data"
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    session.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    session.open_precinct()
    session.scan_ballot()
    session.close_precinct("Sam Patel", "Casey Nguyen")
    part = data_dir / "part_01"
    assert (part / "bundle.json").exists()
    assert not (part / "state.json").exists()
    report = verify_path(data_dir)
    assert report["ok"], report
    assert report["combined_tally"]["ballots_cast"] == 1


def test_empty_part_without_record_fails_closed(tmp_path):
    part = tmp_path / "rbo-data" / "part_01"
    part.mkdir(parents=True)
    (part / "zero_tape.txt").write_text("zero", encoding="utf-8")
    report = verify_path(tmp_path / "rbo-data")
    assert report["ok"] is False
