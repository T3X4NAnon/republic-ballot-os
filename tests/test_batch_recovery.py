import json
from pathlib import Path

from crypto.pq_sign import encode_hex
from crypto.verify_bundle import STATE_FORMAT, verify_path, verify_state
from tabulator.session import PrecinctSession


def test_per_ballot_state_and_multipart_recovery(tmp_path, mock_sane_scanner):
    data_dir = tmp_path / "rbo-data"
    part1 = PrecinctSession(work_dir=tmp_path / "session-1", data_dir=data_dir)
    part1.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    part1.open_precinct()
    fingerprint_1 = part1.snapshot()["public_key_fingerprint"]
    secret_hex = encode_hex(part1.secret_key)
    for expected in range(1, 4):
        part1.scan_ballot()
        state_path = data_dir / "part_01" / "state.json"
        assert state_path.exists()
        state = json.loads(state_path.read_text(encoding="utf-8"))
        report = verify_state(state)
        assert report["ok"], report
        assert state["format"] == STATE_FORMAT
        assert state["payload"]["tally"]["ballots_cast"] == expected
        assert secret_hex not in state_path.read_text(encoding="utf-8")
        for record in state["payload"]["cvrs"]:
            assert "ballot_id" not in record.get("cvr", {})
            assert "prev_hash" not in record
            assert "recorded_at" not in record.get("cvr", {})

    # Simulated power loss: drop the in-memory session without closing.
    recovered = PrecinctSession(work_dir=tmp_path / "session-reboot", data_dir=data_dir)
    snapshot = recovered.snapshot()
    assert snapshot["prior_parts_recovered"] == 3
    assert snapshot["prior_parts_ok"] is True

    part2 = PrecinctSession(work_dir=tmp_path / "session-2", data_dir=data_dir)
    part2.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    part2.open_precinct()
    fingerprint_2 = part2.snapshot()["public_key_fingerprint"]
    assert fingerprint_2 != fingerprint_1
    assert fingerprint_2 in part2.zero_tape
    assert part2.snapshot()["prior_parts_recovered"] == 3
    for _ in range(2):
        part2.scan_ballot()
    part2.close_precinct("Sam Patel", "Casey Nguyen")
    assert (data_dir / "part_02" / "bundle.json").exists()
    assert not (data_dir / "part_02" / "state.json").exists()
    assert (data_dir / "part_01" / "state.json").exists()

    recovery = verify_path(data_dir)
    assert recovery["ok"], recovery
    assert recovery["mode"] == "recovery"
    part_ids = {part["id"]: part for part in recovery["parts"]}
    assert part_ids["part_01"]["ok"] is True
    assert part_ids["part_02"]["ok"] is True
    assert part_ids["part_01"]["fingerprint"] == fingerprint_1
    assert part_ids["part_02"]["fingerprint"] == fingerprint_2
    combined = recovery["combined_tally"]
    assert combined["ballots_cast"] == 5


def test_single_session_bundle_still_verifies(session, mock_sane_scanner, tmp_path):
    session.open_precinct()
    session.scan_ballot()
    session.close_precinct("Sam Patel", "Casey Nguyen")
    path = session.work_dir / "precinct_bundle.json"
    report = verify_path(path)
    assert report["ok"], report
    assert report["mode"] == "bundle"
    assert report["combined_tally"]["ballots_cast"] == 1


def test_secret_key_never_written_to_data_dir(tmp_path, mock_sane_scanner):
    data_dir = tmp_path / "rbo-data"
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    session.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    session.open_precinct()
    secret_hex = encode_hex(session.secret_key)
    session.scan_ballot()
    session.close_precinct("Sam Patel", "Casey Nguyen")
    for path in Path(data_dir).rglob("*"):
        if path.is_file():
            assert secret_hex not in path.read_text(encoding="utf-8", errors="ignore")


def test_legacy_batch_checkpoints_still_verify(tmp_path, mock_sane_scanner):
    """Legacy batch_NNNN.json parts remain verifiable without weakening checks."""
    data_dir = tmp_path / "legacy"
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    session.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    session.open_precinct()
    session.scan_ballot()
    session.scan_ballot()
    state = json.loads((data_dir / "part_01" / "state.json").read_text(encoding="utf-8"))
    checkpoint = dict(state)
    checkpoint["format"] = "republic-ballot-os-batch-checkpoint"
    payload = dict(state["payload"])
    payload["batch_number"] = 1
    checkpoint["payload"] = payload
    # Re-sign is unnecessary for this negative path; write a real signed batch
    # by reconstructing from the live session helpers.
    from crypto.audit_log import canonical_json, sha3_256_hex
    from crypto.pq_sign import encode_hex, sign_bytes

    payload_bytes = canonical_json(payload)
    checkpoint["payload_sha3_256"] = sha3_256_hex(payload_bytes)
    checkpoint["signature_hex"] = encode_hex(
        sign_bytes(session.secret_key, payload_bytes, deterministic=True)
    )
    part = data_dir / "part_01"
    (part / "state.json").unlink()
    (part / "batch_0001.json").write_text(json.dumps(checkpoint, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report = verify_path(data_dir)
    assert report["ok"], report
    assert report["combined_tally"]["ballots_cast"] == 2
