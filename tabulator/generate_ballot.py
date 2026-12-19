#!/usr/bin/env python3
"""Generate scannable test ballot PNGs with fiducial marks and configurable fills."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont

from tabulator.ballot_spec import iter_bubbles, load_ballot_spec

DEFAULT_SPEC = Path(__file__).resolve().parents[1] / "demo" / "sample_election.json"


def generate_ballot(
    spec: dict[str, Any],
    marks: dict[str, list[str]] | None = None,
    *,
    fill_style: str = "filled",
    marginal_contests: list[str] | None = None,
    output_path: str | Path | None = None,
) -> Image.Image:
    """Render a grayscale ballot image.

    ``marks`` maps contest id to the candidate ids that should be filled.
    ``fill_style`` is ``filled`` or ``marginal``. Contests listed in
    ``marginal_contests`` always receive a marginal fill even when the rest of
    the ballot is fully marked.
    """
    marks = marks or {}
    marginal_contests = set(marginal_contests or [])
    width = spec["page"]["width_px"]
    height = spec["page"]["height_px"]
    image = Image.new("L", (width, height), 255)
    draw = ImageDraw.Draw(image)
    font = _font(18)
    small = _font(14)
    title = _font(26)

    for mark in spec["fiducials"]:
        x, y, size = mark["x"], mark["y"], mark["size"]
        draw.rectangle([x, y, x + size, y + size], fill=0)

    draw.text((80, 88), spec["election_name"], fill=0, font=title)
    draw.text((80, 124), f"{spec['jurisdiction']}  ·  {spec['precinct_name']}", fill=0, font=font)
    draw.text((80, 150), f"Style {spec['ballot_style']}  ·  Official test ballot", fill=0, font=small)
    draw.line([(80, 178), (770, 178)], fill=0, width=2)
    draw.text(
        (80, 190),
        "Fill the oval completely. Do not mark more choices than allowed.",
        fill=40,
        font=small,
    )

    radius = spec["omr"]["bubble_radius"]
    last_contest = None
    for bubble in iter_bubbles(spec):
        contest_id = bubble["contest_id"]
        if contest_id != last_contest:
            contest = next(item for item in spec["contests"] if item["id"] == contest_id)
            header_y = bubble["y"] - 36
            draw.text((80, header_y), contest["title"], fill=0, font=font)
            last_contest = contest_id

        cx, cy = bubble["x"], bubble["y"]
        draw.ellipse([cx - radius, cy - radius, cx + radius, cy + radius], outline=0, width=2)
        draw.text((cx + radius + 12, cy - 10), bubble["name"], fill=0, font=font)

        selected = bubble["candidate_id"] in marks.get(contest_id, [])
        if not selected:
            continue
        style = "marginal" if (fill_style == "marginal" or contest_id in marginal_contests) else "filled"
        _fill_bubble(draw, cx, cy, radius, style)

    draw.text((80, 1000), f"Election ID {spec['election_id']}", fill=60, font=small)
    draw.text((80, 1020), "Retain this ballot for the public paper audit trail.", fill=60, font=small)

    if output_path is not None:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        image.save(path, format="PNG")
    return image


def _fill_bubble(draw: ImageDraw.ImageDraw, cx: int, cy: int, radius: int, style: str) -> None:
    inset = 3
    box = [cx - radius + inset, cy - radius + inset, cx + radius - inset, cy + radius - inset]
    if style == "marginal":
        # Mid-gray fill is visible to a human but stays below the firm-mark threshold.
        draw.ellipse(box, fill=150)
        return
    draw.ellipse(box, fill=0)


def _font(size: int) -> ImageFont.ImageFont:
    for candidate in (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    ):
        if Path(candidate).exists():
            return ImageFont.truetype(candidate, size)
    return ImageFont.load_default()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate a Republic Ballot OS test ballot PNG.")
    parser.add_argument("--spec", type=Path, default=DEFAULT_SPEC)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--marks", type=Path, help="JSON object mapping contest id to candidate ids")
    parser.add_argument("--fill-style", choices=("filled", "marginal"), default="filled")
    args = parser.parse_args(argv)

    spec = load_ballot_spec(args.spec)
    marks = json.loads(args.marks.read_text(encoding="utf-8")) if args.marks else {}
    generate_ballot(spec, marks, fill_style=args.fill_style, output_path=args.out)
    print(args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
