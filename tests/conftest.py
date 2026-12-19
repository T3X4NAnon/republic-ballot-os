from __future__ import annotations

from pathlib import Path

import pytest

from tabulator.ballot_spec import load_ballot_spec
from tabulator.session import PrecinctSession

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def spec():
    return load_ballot_spec(ROOT / "demo" / "sample_election.json")


@pytest.fixture
def session(tmp_path):
    return PrecinctSession(work_dir=tmp_path / "session")
