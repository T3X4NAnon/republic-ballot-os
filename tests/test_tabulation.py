import json
from copy import deepcopy
from pathlib import Path

from crypto.verify_bundle import verify_bundle
from tabulator.generate_ballot import generate_ballot
from tabulator.omr import interpret_ballot


def test_end_to_end_tabulation_and_signed_bundle(session, spec, tmp_path):
    session.open_precinct()
    assert "Ballots cast .............. 0" in session.zero_tape

    deck = json.loads((Path(__file__).resolve().parents[1] / "demo" / "sample_deck.json").read_text())
    for item in deck["ballots"]:
        session.scan_ballot(mode="demo")

    snapshot = session.close_precinct()
    bundle = session.export_bundle()
    report = verify_bundle(bundle)
    assert report["ok"], report

    tally = bundle["payload"]["tally"]
    # Demo deck: two valid ballots, one undervote, plus overvote/blank/marginal.
    # Blank ballots are accepted as undervotes. Overvote and marginal are held.
    assert tally["ballots_cast"] == 6
    assert tally["ballots_adjudicate"] == 2
    assert tally["ballots_accepted"] == 4
    assert tally["contests"]["commissioner"]["candidates"]["commissioner-a"] == 1
    assert tally["contests"]["commissioner"]["candidates"]["commissioner-b"] == 1
    assert tally["contests"]["commissioner"]["candidates"]["commissioner-c"] == 1
    assert snapshot["has_bundle"] is True
    assert (session.work_dir / "closing_tape.txt").exists()


def test_tampered_bundle_fails_verification(session):
    session.open_precinct()
    session.scan_ballot(mode="demo")
    session.close_precinct()
    bundle = deepcopy(session.export_bundle())
    bundle["payload"]["tally"]["ballots_cast"] = 99
    report = verify_bundle(bundle)
    assert report["ok"] is False
    names = {check["name"]: check["ok"] for check in report["checks"]}
    assert names["payload_sha3_256"] is False or names["ml_dsa_65_signature"] is False


def test_tampered_cvr_breaks_chain(session):
    session.open_precinct()
    session.scan_ballot(mode="demo")
    session.close_precinct()
    bundle = deepcopy(session.export_bundle())
    bundle["payload"]["cvrs"][0]["cvr"]["contests"]["commissioner"]["selections"] = ["commissioner-c"]
    report = verify_bundle(bundle)
    assert report["ok"] is False
    names = {check["name"]: check["ok"] for check in report["checks"]}
    assert names["cvr_hash_chain"] is False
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
