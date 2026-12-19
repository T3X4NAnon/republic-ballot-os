from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
TESTS = Path(__file__).resolve().parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

from generate_ballot import generate_ballot
from tabulator.ballot_spec import load_ballot_spec
from tabulator.scanner import SaneScanner
from tabulator.session import PrecinctSession
from ui.app import KIOSK_TOKEN, app, session as kiosk_session


@pytest.fixture
def spec():
    return load_ballot_spec(ROOT / "demo" / "sample_election.json")


@pytest.fixture
def session(tmp_path):
    return PrecinctSession(work_dir=tmp_path / "session")


@pytest.fixture
def sample_deck():
    return json.loads((TESTS / "fixtures" / "sample_deck.json").read_text(encoding="utf-8"))


@pytest.fixture
def mock_sane_scanner(monkeypatch, spec, sample_deck):
    """Feed test-fixture ballot images through the production SANE scan path."""
    state = {"index": 0}

    def fake_scan(self, output_path, source=None):
        item = sample_deck["ballots"][state["index"] % len(sample_deck["ballots"])]
        state["index"] += 1
        image = generate_ballot(
            spec,
            item.get("marks", {}),
            fill_style=item.get("fill_style", "filled"),
            marginal_contests=item.get("marginal_contests"),
            output_path=output_path,
        )
        return {
            "mode": "sane",
            "device": "test-fixture",
            "source": source or "default",
            "path": str(output_path),
            "width": image.width,
            "height": image.height,
        }

    monkeypatch.setattr(SaneScanner, "scan", fake_scan)
    return state


@pytest.fixture
def kiosk_client():
    kiosk_session.reset()
    client = TestClient(app, base_url="http://127.0.0.1:8080")
    client.headers.update({"Authorization": f"Bearer {KIOSK_TOKEN}"})
    return client
