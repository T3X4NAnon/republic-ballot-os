"""Load and validate a Republic Ballot OS JSON ballot definition."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

REQUIRED_TOP_LEVEL = (
    "schema_version",
    "election_id",
    "election_name",
    "precinct_id",
    "page",
    "fiducials",
    "omr",
    "contests",
)


class BallotSpecError(ValueError):
    """Raised when a ballot definition is missing required fields."""


def load_ballot_spec(path: str | Path) -> dict[str, Any]:
    spec_path = Path(path)
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    validate_ballot_spec(spec)
    spec["_source_path"] = str(spec_path)
    return spec


def validate_ballot_spec(spec: dict[str, Any]) -> None:
    missing = [field for field in REQUIRED_TOP_LEVEL if field not in spec]
    if missing:
        raise BallotSpecError(f"ballot spec missing fields: {', '.join(missing)}")

    page = spec["page"]
    for field in ("width_px", "height_px", "dpi"):
        if field not in page:
            raise BallotSpecError(f"page missing {field}")

    if len(spec["fiducials"]) != 4:
        raise BallotSpecError("exactly four fiducial marks are required")

    contest_ids: set[str] = set()
    candidate_ids: set[str] = set()
    for contest in spec["contests"]:
        contest_id = contest.get("id")
        if not contest_id or contest_id in contest_ids:
            raise BallotSpecError(f"invalid or duplicate contest id: {contest_id!r}")
        contest_ids.add(contest_id)
        if not contest.get("candidates"):
            raise BallotSpecError(f"contest {contest_id} has no candidates")
        for candidate in contest["candidates"]:
            candidate_id = candidate.get("id")
            if not candidate_id or candidate_id in candidate_ids:
                raise BallotSpecError(f"invalid or duplicate candidate id: {candidate_id!r}")
            candidate_ids.add(candidate_id)
            bubble = candidate.get("bubble") or {}
            if "x" not in bubble or "y" not in bubble:
                raise BallotSpecError(f"candidate {candidate_id} is missing bubble coordinates")


def contest_map(spec: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {contest["id"]: contest for contest in spec["contests"]}


def iter_bubbles(spec: dict[str, Any]):
    radius = spec["omr"]["bubble_radius"]
    for contest in spec["contests"]:
        for candidate in contest["candidates"]:
            yield {
                "contest_id": contest["id"],
                "candidate_id": candidate["id"],
                "name": candidate["name"],
                "x": candidate["bubble"]["x"],
                "y": candidate["bubble"]["y"],
                "radius": radius,
            }


def fiducial_centers(spec: dict[str, Any]) -> dict[str, tuple[float, float]]:
    centers = {}
    for mark in spec["fiducials"]:
        half = mark["size"] / 2.0
        centers[mark["id"]] = (mark["x"] + half, mark["y"] + half)
    return centers
