from crypto.audit_log import AuditLog, GENESIS_HASH, verify_chain
from crypto.cvr import prepare_exported_cvrs, verify_exported_cvrs


def test_audit_log_chains_and_verifies():
    log = AuditLog()
    first = log.record("precinct_open", {"precinct_id": "PCT-001"})
    second = log.record("zero_tape_printed", {"public_key_fingerprint": "abc"})
    assert first["prev_hash"] == GENESIS_HASH
    assert second["prev_hash"] == first["hash"]
    assert first["seq"] == 0
    assert second["seq"] == 1
    assert isinstance(first["monotonic_ns"], int)
    assert second["monotonic_ns"] > first["monotonic_ns"]
    ok, detail = log.verify()
    assert ok, detail
    assert log.head == second["hash"]


def test_audit_log_detects_payload_tamper():
    log = AuditLog()
    log.record("precinct_open", {"precinct_id": "PCT-001"})
    log.record("precinct_close", {"ballots_cast": 2})
    records = log.records
    records[1]["payload"]["ballots_cast"] = 99
    ok, detail = verify_chain("audit", records)
    assert ok is False
    assert "tamper" in detail or "mismatch" in detail


def test_audit_log_detects_deleted_record():
    log = AuditLog()
    log.record("precinct_open", {})
    log.record("zero_tape_printed", {})
    log.record("precinct_close", {})
    records = log.records
    del records[1]
    ok, _ = verify_chain("audit", records)
    assert ok is False


def test_exported_cvrs_omit_scan_order_and_verify():
    bodies = [
        {
            "ballot_id": "B-0001",
            "recorded_at": "2026-11-03T12:00:00Z",
            "image_sha3_256": "a" * 64,
            "ballot_status": "accepted",
            "needs_adjudication": False,
            "contests": {},
        },
        {
            "ballot_id": "B-0002",
            "recorded_at": "2026-11-03T12:01:00Z",
            "image_sha3_256": "b" * 64,
            "ballot_status": "accepted",
            "needs_adjudication": False,
            "contests": {},
        },
    ]
    exported = prepare_exported_cvrs(bodies)
    ok, detail = verify_exported_cvrs(exported)
    assert ok, detail
    for record in exported:
        assert "prev_hash" not in record
        assert "seq" not in record
        assert "recorded_at" not in record
        assert "ballot_id" not in record
        assert "ballot_id" not in record["cvr"]
        assert "recorded_at" not in record["cvr"]
