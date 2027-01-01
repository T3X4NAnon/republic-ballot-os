import json
from copy import deepcopy

from crypto.cvr import prepare_exported_cvrs, verify_exported_cvrs
from crypto.verify_bundle import verify_bundle
from tabulator.session import PrecinctSession


def test_exported_bundle_cvrs_are_shuffled_and_omit_scan_order(session, mock_sane_scanner):
    session.open_precinct()
    for _ in range(6):
        session.scan_ballot()
    session.close_precinct("Sam Patel", "Casey Nguyen")
    bundle = session.export_bundle()
    cvrs = bundle["payload"]["cvrs"]
    assert len(cvrs) == 6
    ok, detail = verify_exported_cvrs(cvrs)
    assert ok, detail
    scan_ids = [f"B-{index:04d}" for index in range(1, 7)]
    exported_blob = str(cvrs)
    for ballot_id in scan_ids:
        assert ballot_id not in exported_blob
    for record in cvrs:
        assert "prev_hash" not in record
        assert "seq" not in record
        assert "recorded_at" not in record.get("cvr", {})
        assert "ballot_id" not in record.get("cvr", {})
        assert "scan" not in record.get("cvr", {})
    report = verify_bundle(bundle)
    assert report["ok"], report


def test_shuffle_uses_system_random(monkeypatch):
    calls = {"count": 0}
    original = __import__("secrets").SystemRandom.shuffle

    def tracking_shuffle(self, values):
        calls["count"] += 1
        return original(self, values)

    monkeypatch.setattr("secrets.SystemRandom.shuffle", tracking_shuffle)
    prepare_exported_cvrs(
        [
            {
                "image_sha3_256": "a" * 64,
                "ballot_status": "accepted",
                "needs_adjudication": False,
                "contests": {},
            }
        ]
    )
    assert calls["count"] == 1


def test_verifier_rejects_restored_scan_order_fields(session, mock_sane_scanner):
    session.open_precinct()
    session.scan_ballot()
    session.close_precinct("Sam Patel", "Casey Nguyen")
    bundle = deepcopy(session.export_bundle())
    bundle["payload"]["cvrs"][0]["prev_hash"] = "0" * 64
    bundle["payload"]["cvrs"][0]["seq"] = 0
    report = verify_bundle(bundle)
    assert report["ok"] is False
    names = {check["name"]: check["ok"] for check in report["checks"]}
    assert names["cvr_shuffled_set"] is False


def test_state_json_and_data_dir_omit_scan_order_and_ballot_timestamps(tmp_path, mock_sane_scanner):
    data_dir = tmp_path / "rbo-data"
    session = PrecinctSession(work_dir=tmp_path / "session", data_dir=data_dir)
    session.confirm_opening_clock("Morgan Ellis", "Riley Chen")
    session.open_precinct()
    for _ in range(3):
        session.scan_ballot()
    state_text = (data_dir / "part_01" / "state.json").read_text(encoding="utf-8")
    state = json.loads(state_text)
    assert "audit_log" not in state["payload"]
    for ballot_id in ("B-0001", "B-0002", "B-0003"):
        assert ballot_id not in state_text
    for record in state["payload"]["cvrs"]:
        assert "recorded_at" not in record
        assert "seq" not in record
        assert "ballot_id" not in record.get("cvr", {})
        assert "scan" not in record.get("cvr", {})
        assert "timestamp" not in record.get("cvr", {})
    disk_blob = "\n".join(
        path.read_text(encoding="utf-8", errors="ignore")
        for path in data_dir.rglob("*")
        if path.is_file()
    )
    assert "B-0001" not in disk_blob
    assert "ballot_scanned" not in disk_blob
    events = [record["event"] for record in session.audit.records]
    assert "precinct_open" in events
    assert "zero_tape_printed" in events
    assert "clock_confirmed" in events
    assert "ballot_scanned" not in events
    session.close_precinct("Sam Patel", "Casey Nguyen")
    bundle = json.loads((data_dir / "part_01" / "bundle.json").read_text(encoding="utf-8"))
    close_events = [record["event"] for record in bundle["payload"]["audit_log"]]
    assert "ballot_scanned" not in close_events
    assert close_events[-1] == "precinct_close"
    bundle_blob = json.dumps(bundle)
    assert "B-0001" not in bundle_blob
