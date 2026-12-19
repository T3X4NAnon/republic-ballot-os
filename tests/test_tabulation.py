from copy import deepcopy

from crypto.verify_bundle import verify_bundle
from generate_ballot import generate_ballot
from tabulator.omr import interpret_ballot
from tabulator.scanner import ScannerError


def test_end_to_end_tabulation_and_signed_bundle(session, mock_sane_scanner):
    session.open_precinct()
    assert "Ballots cast .............. 0" in session.zero_tape
    fingerprint = session.snapshot()["public_key_fingerprint"]
    assert fingerprint in session.zero_tape
    assert "ML-DSA-65 PUBLIC KEY SHA3-256 FINGERPRINT" in session.zero_tape

    for _ in range(6):
        session.scan_ballot()

    snapshot = session.close_precinct()
    bundle = session.export_bundle()
    report = verify_bundle(bundle)
    assert report["ok"], report

    tally = bundle["payload"]["tally"]
    # Fixture deck: two valid ballots, one undervote, plus overvote/blank/marginal.
    # Blank ballots are accepted as undervotes. Overvote and marginal are held.
    assert tally["ballots_cast"] == 6
    assert tally["ballots_adjudicate"] == 2
    assert tally["ballots_accepted"] == 4
    assert tally["contests"]["commissioner"]["candidates"]["commissioner-a"] == 1
    assert tally["contests"]["commissioner"]["candidates"]["commissioner-b"] == 1
    assert tally["contests"]["commissioner"]["candidates"]["commissioner-c"] == 1
    assert snapshot["has_bundle"] is True
    assert (session.work_dir / "closing_tape.txt").exists()
    assert fingerprint in session.closing_tape
    events = [record["event"] for record in bundle["payload"]["audit_log"]]
    assert "ballot_scanned" not in events
    assert events[0] == "precinct_open"
    assert "zero_tape_printed" in events
    assert events[-1] == "precinct_close"


def test_scan_without_sane_hardware_fails_closed(session):
    session.open_precinct()
    try:
        session.scan_ballot()
        raised = False
    except ScannerError as exc:
        raised = True
        assert "SANE" in str(exc) or "scanimage" in str(exc)
    assert raised is True
    assert session.ballots == []
    events = [record["event"] for record in session.audit.records]
    assert "hardware_error" in events


def test_tampered_bundle_fails_verification(session, mock_sane_scanner):
    session.open_precinct()
    session.scan_ballot()
    session.close_precinct()
    bundle = deepcopy(session.export_bundle())
    bundle["payload"]["tally"]["ballots_cast"] = 99
    report = verify_bundle(bundle)
    assert report["ok"] is False
    names = {check["name"]: check["ok"] for check in report["checks"]}
    assert names["payload_sha3_256"] is False or names["ml_dsa_65_signature"] is False


def test_tampered_cvr_fails_verification(session, mock_sane_scanner):
    session.open_precinct()
    session.scan_ballot()
    session.close_precinct()
    bundle = deepcopy(session.export_bundle())
    bundle["payload"]["cvrs"][0]["cvr"]["contests"]["commissioner"]["selections"] = ["commissioner-c"]
    report = verify_bundle(bundle)
    assert report["ok"] is False
    names = {check["name"]: check["ok"] for check in report["checks"]}
    assert names["cvr_shuffled_set"] is False
    assert names["ml_dsa_65_signature"] is False


def test_generated_ballot_matches_declared_marks(spec, tmp_path):
    marks = {
        "commissioner": ["commissioner-c"],
        "school-board": ["school-a"],
        "prop-parks": ["prop-parks-no"],
        "prop-library": ["prop-library-yes"],
    }
    path = tmp_path / "ballot.png"
    generate_ballot(spec, marks, output_path=path)
    result = interpret_ballot(path, spec)
    assert result["contests"]["commissioner"]["selections"] == ["commissioner-c"]
    assert result["contests"]["prop-library"]["selections"] == ["prop-library-yes"]
