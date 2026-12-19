from crypto.audit_log import AuditLog, CvrLedger, GENESIS_HASH, verify_chain


def test_audit_log_chains_and_verifies():
    log = AuditLog()
    first = log.record("precinct_open", {"precinct_id": "PCT-001"})
    second = log.record("ballot_scanned", {"ballot_id": "B-0001"})
    assert first["prev_hash"] == GENESIS_HASH
    assert second["prev_hash"] == first["hash"]
    ok, detail = log.verify()
    assert ok, detail
    assert log.head == second["hash"]


def test_audit_log_detects_payload_tamper():
    log = AuditLog()
    log.record("precinct_open", {"precinct_id": "PCT-001"})
    log.record("ballot_scanned", {"ballot_id": "B-0001"})
    records = log.records
    records[1]["payload"]["ballot_id"] = "B-9999"
    ok, detail = verify_chain("audit", records)
    assert ok is False
    assert "tamper" in detail or "mismatch" in detail


def test_audit_log_detects_deleted_record():
    log = AuditLog()
    log.record("precinct_open", {})
    log.record("ballot_scanned", {"ballot_id": "B-0001"})
    log.record("precinct_close", {})
    records = log.records
    del records[1]
    ok, _ = verify_chain("audit", records)
    assert ok is False


def test_cvr_ledger_detects_reordered_records():
    ledger = CvrLedger()
    ledger.record_cvr({"ballot_id": "B-0001"})
    ledger.record_cvr({"ballot_id": "B-0002"})
    records = ledger.records
    records[0], records[1] = records[1], records[0]
    ok, _ = ledger.verify(records)
    assert ok is False
