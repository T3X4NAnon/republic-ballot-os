import json
from pathlib import Path

from crypto.pq_sign import encode_hex
from crypto.verify_bundle import verify_checkpoint, verify_path
from tabulator.session import PrecinctSession


def test_signed_batch_checkpoints_and_multipart_recovery(tmp_path, mock_sane_scanner, monkeypatch):
    monkeypatch.setenv("RBO_BATCH_SIZE", "2")
    data_dir = tmp_path / "rbo-data"
    part1 = PrecinctSession(work_dir=tmp_path / "session-1", data_dir=data_dir)
    part1.open_precinct()
    fingerprint_1 = part1.snapshot()["public_key_fingerprint"]
    secret_hex = encode_hex(part1.secret_key)
    for _ in range(3):
        part1.scan_ballot()
    # Power loss after one completed batch of 2; the third ballot is uncheckpointed.
    assert part1.batch_number == 1
    batch_path = data_dir / "part_01" / "batch_0001.json"
    assert batch_path.exists()
    checkpoint = json.loads(batch_path.read_text(encoding="utf-8"))
    report = verify_checkpoint(checkpoint)
    assert report["ok"], report
    assert checkpoint["public_key_fingerprint"] == fingerprint_1
    written = batch_path.read_text(encoding="utf-8")
    assert secret_hex not in written
    for record in checkpoint["payload"]["cvrs"]:
        assert "ballot_id" not in record.get("cvr", {})
        assert "prev_hash" not in record
        assert "recorded_at" not in record.get("cvr", {})

    # Reboot: new ephemeral keypair, new witnessed zero tape, remaining ballots as Part 2.
    part2 = PrecinctSession(work_dir=tmp_path / "session-2", data_dir=data_dir)
    part2.open_precinct()
    fingerprint_2 = part2.snapshot()["public_key_fingerprint"]
    assert fingerprint_2 != fingerprint_1
    assert fingerprint_2 in part2.zero_tape
    for _ in range(2):
        part2.scan_ballot()
    part2.close_precinct()
    assert (data_dir / "part_02" / "precinct_bundle.json").exists()

    recovery = verify_path(data_dir)
    assert recovery["ok"], recovery
    assert recovery["mode"] == "recovery"
    part_ids = {part["id"]: part for part in recovery["parts"]}
    assert part_ids["part_01"]["ok"] is True
    assert part_ids["part_02"]["ok"] is True
    assert part_ids["part_01"]["fingerprint"] == fingerprint_1
    assert part_ids["part_02"]["fingerprint"] == fingerprint_2
    combined = recovery["combined_tally"]
    # Part 1 kept 2 checkpointed ballots; the uncheckpointed third ballot is rescanned in Part 2
    # together with one additional ballot, for 2 + 2 = 4 verified CVRs.
    assert combined["ballots_cast"] == 4


def test_single_session_bundle_still_verifies(session, mock_sane_scanner, tmp_path):
    session.open_precinct()
    session.scan_ballot()
    session.close_precinct()
    path = session.work_dir / "precinct_bundle.json"
    report = verify_path(path)
    assert report["ok"], report
    assert report["mode"] == "bundle"
    assert report["combined_tally"]["ballots_cast"] == 1


def test_secret_key_never_written_to_data_dir(tmp_path, mock_sane_scanner, monkeypatch):
    monkeypatch.setenv("RBO_BATCH_SIZE", "1")
    data_dir = tmp_path / "rbo-data"
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    session.open_precinct()
    secret_hex = encode_hex(session.secret_key)
    session.scan_ballot()
    session.close_precinct()
    for path in Path(data_dir).rglob("*"):
        if path.is_file():
            assert secret_hex not in path.read_text(encoding="utf-8", errors="ignore")
