from tabulator.generate_ballot import generate_ballot
from tabulator.omr import interpret_ballot


def _read(spec, marks, **kwargs):
    image = generate_ballot(spec, marks, **kwargs)
    return interpret_ballot(image, spec)


def test_omr_reads_valid_marks(spec):
    result = _read(
        spec,
        {
            "commissioner": ["commissioner-a"],
            "school-board": ["school-b"],
            "prop-parks": ["prop-parks-yes"],
            "prop-library": ["prop-library-no"],
        },
    )
    assert result["ballot_status"] == "accepted"
    assert result["contests"]["commissioner"]["selections"] == ["commissioner-a"]
    assert result["contests"]["school-board"]["selections"] == ["school-b"]
    assert result["needs_adjudication"] is False


def test_omr_detects_undervote(spec):
    result = _read(
        spec,
        {
            "commissioner": ["commissioner-b"],
            "school-board": [],
            "prop-parks": ["prop-parks-yes"],
            "prop-library": ["prop-library-yes"],
        },
    )
    assert result["ballot_status"] == "accepted"
    assert result["contests"]["school-board"]["status"] == "undervote"


def test_omr_detects_overvote(spec):
    result = _read(
        spec,
        {
            "commissioner": ["commissioner-a", "commissioner-b"],
            "school-board": ["school-c"],
            "prop-parks": ["prop-parks-yes"],
            "prop-library": ["prop-library-no"],
        },
    )
    assert result["ballot_status"] == "adjudicate"
    assert result["contests"]["commissioner"]["status"] == "overvote"
    assert result["needs_adjudication"] is True


def test_omr_detects_blank_ballot(spec):
    result = _read(spec, {})
    assert result["ballot_status"] == "blank"
    assert all(contest["status"] == "undervote" for contest in result["contests"].values())


def test_omr_flags_marginal_marks(spec):
    result = _read(
        spec,
        {
            "commissioner": ["commissioner-a"],
            "school-board": ["school-b"],
            "prop-parks": ["prop-parks-yes"],
            "prop-library": ["prop-library-yes"],
        },
        marginal_contests=["prop-library"],
    )
    assert result["ballot_status"] == "adjudicate"
    assert result["contests"]["prop-library"]["status"] == "marginal"
    assert result["contests"]["commissioner"]["status"] == "valid"


def test_fiducials_are_registered(spec):
    result = _read(spec, {"commissioner": ["commissioner-a"]})
    assert set(result["fiducials"]) == {"tl", "tr", "bl", "br"}
    assert abs(result["fiducials"]["tl"][0] - 50) < 1.5
    assert abs(result["fiducials"]["br"][1] - 1050) < 1.5
