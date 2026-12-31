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
    assert "ML-DSA-87 PUBLIC KEY SHA3-256 FINGERPRINT" in session.zero_tape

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
    assert names["payload_sha3_256"] is False or names["ml_dsa_signature"] is False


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
    assert names["ml_dsa_signature"] is False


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


def test_bundle_rejects_algorithm_downgrade_and_signature_stripping(session, mock_sane_scanner):
    session.open_precinct()
    session.scan_ballot()
    session.close_precinct()
    base = session.export_bundle()

    # Verify CNSA 2.0 ML-DSA-87 metadata on clean bundle
    clean_report = verify_bundle(base)
    assert clean_report["ok"] is True
    assert clean_report["algorithm"] == "ML-DSA-87"
    assert clean_report["legacy_algorithm"] is False

    # 1. Downgrade attempt: relabel ML-DSA-87 bundle as ML-DSA-65
    downgraded = deepcopy(base)
    downgraded["algorithm"] = "ML-DSA-65"
    down_report = verify_bundle(downgraded)
    assert down_report["ok"] is False
    down_names = {check["name"]: check["ok"] for check in down_report["checks"]}
    assert down_names["ml_dsa_signature"] is False

    # 2. Classical algorithm substitution attempt: relabel as Ed25519
    classical = deepcopy(base)
    classical["algorithm"] = "Ed25519"
    cls_report = verify_bundle(classical)
    assert cls_report["ok"] is False
    cls_names = {check["name"]: check["ok"] for check in cls_report["checks"]}
    assert cls_names["algorithm"] is False
    assert cls_names["ml_dsa_signature"] is False

    # 3. Signature stripping attempt
    stripped = deepcopy(base)
    stripped["signature_hex"] = ""
    strip_report = verify_bundle(stripped)
    assert strip_report["ok"] is False
    strip_names = {check["name"]: check["ok"] for check in strip_report["checks"]}
    assert strip_names["ml_dsa_signature"] is False

    # 4. 1-byte signature tamper
    sig_tampered = deepcopy(base)
    raw_sig = bytearray.fromhex(sig_tampered["signature_hex"])
    raw_sig[0] ^= 0x01
    sig_tampered["signature_hex"] = raw_sig.hex()
    sig_report = verify_bundle(sig_tampered)
    assert sig_report["ok"] is False
    sig_names = {check["name"]: check["ok"] for check in sig_report["checks"]}
    assert sig_names["ml_dsa_signature"] is False


def test_legacy_mldsa65_bundle_verifies_with_legacy_indicator(session, mock_sane_scanner):
    from crypto.audit_log import canonical_json, sha3_256_hex
    from crypto.pq_sign import (
        LEGACY_ALGORITHM,
        encode_hex,
        generate_keypair,
        public_key_fingerprint,
        sign_bytes,
    )

    session.open_precinct()
    session.scan_ballot()
    session.close_precinct()
    legacy_bundle = deepcopy(session.export_bundle())

    pub65, sec65 = generate_keypair(algorithm=LEGACY_ALGORITHM)
    payload_bytes = canonical_json(legacy_bundle["payload"])
    sig65 = sign_bytes(sec65, payload_bytes, algorithm=LEGACY_ALGORITHM)
    legacy_bundle["algorithm"] = LEGACY_ALGORITHM
    legacy_bundle["payload_sha3_256"] = sha3_256_hex(payload_bytes)
    legacy_bundle["public_key_hex"] = encode_hex(pub65)
    legacy_bundle["public_key_fingerprint"] = public_key_fingerprint(
        pub65, algorithm=LEGACY_ALGORITHM
    )
    legacy_bundle["signature_hex"] = encode_hex(sig65)

    report = verify_bundle(legacy_bundle)
    assert report["ok"] is True, report
    assert report["algorithm"] == "ML-DSA-65"
    assert report["legacy_algorithm"] is True
    alg_check = next(c for c in report["checks"] if c["name"] == "algorithm")
    assert "legacy" in alg_check["detail"].lower()
