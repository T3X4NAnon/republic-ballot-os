"""Deterministic Optical Mark Recognition for Republic Ballot OS.

The engine locates the four corner fiducials, maps ballot-spec coordinates onto
the scanned image with a planar homography, measures each bubble's fill ratio,
and classifies contests. Marginal and overvote ballots are flagged for human
bipartisan adjudication; the software does not guess voter intent.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image, ImageDraw

from tabulator.ballot_spec import fiducial_centers, iter_bubbles


class OmrError(RuntimeError):
    """Raised when a ballot cannot be registered from its fiducial marks."""


def interpret_ballot(image: Image.Image | str | Path, spec: dict[str, Any]) -> dict[str, Any]:
    """Return bubble measurements, contest outcomes, and a ballot-level status."""
    gray = _as_gray_array(image)
    found = locate_fiducials(gray, spec)
    expected = fiducial_centers(spec)
    src = np.array([expected[key] for key in ("tl", "tr", "br", "bl")], dtype=np.float64)
    dst = np.array([found[key] for key in ("tl", "tr", "br", "bl")], dtype=np.float64)
    homography = compute_homography(src, dst)

    bubbles = []
    for bubble in iter_bubbles(spec):
        mapped = apply_homography(homography, bubble["x"], bubble["y"])
        measurement = measure_bubble(gray, mapped[0], mapped[1], bubble["radius"], spec["omr"])
        bubbles.append(
            {
                "contest_id": bubble["contest_id"],
                "candidate_id": bubble["candidate_id"],
                "name": bubble["name"],
                "spec_x": bubble["x"],
                "spec_y": bubble["y"],
                "image_x": round(mapped[0], 2),
                "image_y": round(mapped[1], 2),
                "radius": bubble["radius"],
                **measurement,
            }
        )

    contests = classify_contests(spec, bubbles)
    ballot_status = ballot_status_from_contests(contests)
    return {
        "fiducials": {key: [round(found[key][0], 2), round(found[key][1], 2)] for key in found},
        "bubbles": bubbles,
        "contests": contests,
        "ballot_status": ballot_status,
        "needs_adjudication": ballot_status == "adjudicate",
    }


def locate_fiducials(gray: np.ndarray, spec: dict[str, Any]) -> dict[str, tuple[float, float]]:
    """Find the compact square fiducial in each corner.

    Corner windows are intentionally large enough for modest scan shift, so the
    detector selects a square blob near the expected fiducial area instead of
    averaging every dark pixel (which would be pulled off by nearby text).
    """
    height, width = gray.shape
    found: dict[str, tuple[float, float]] = {}
    windows = {
        "tl": (0, 0, int(width * 0.18), int(height * 0.16)),
        "tr": (int(width * 0.82), 0, width, int(height * 0.16)),
        "bl": (0, int(height * 0.84), int(width * 0.18), height),
        "br": (int(width * 0.82), int(height * 0.84), width, height),
    }
    expected_size = float(spec["fiducials"][0]["size"])
    expected_area = expected_size ** 2
    for mark_id, (x0, y0, x1, y1) in windows.items():
        window = gray[y0:y1, x0:x1]
        blob = _best_square_blob(window < 80, expected_area, expected_size)
        if blob is None:
            raise OmrError(f"fiducial {mark_id} not found")
        found[mark_id] = (blob[0] + x0, blob[1] + y0)
    return found


def _best_square_blob(
    mask: np.ndarray,
    expected_area: float,
    expected_size: float,
) -> tuple[float, float] | None:
    height, width = mask.shape
    visited = np.zeros_like(mask, dtype=bool)
    best: tuple[float, float, float] | None = None
    for y in range(height):
        for x in range(width):
            if not mask[y, x] or visited[y, x]:
                continue
            pixels = _flood(mask, visited, x, y)
            area = len(pixels)
            if area < expected_area * 0.45 or area > expected_area * 1.8:
                continue
            xs = [p[0] for p in pixels]
            ys = [p[1] for p in pixels]
            blob_w = max(xs) - min(xs) + 1
            blob_h = max(ys) - min(ys) + 1
            if blob_w < expected_size * 0.6 or blob_h < expected_size * 0.6:
                continue
            aspect = blob_w / blob_h
            if aspect < 0.7 or aspect > 1.3:
                continue
            fill = area / float(blob_w * blob_h)
            if fill < 0.7:
                continue
            score = abs(area - expected_area) + abs(blob_w - expected_size) + abs(blob_h - expected_size)
            cx = float(sum(xs) / area)
            cy = float(sum(ys) / area)
            if best is None or score < best[0]:
                best = (score, cx, cy)
    if best is None:
        return None
    return best[1], best[2]


def _flood(mask: np.ndarray, visited: np.ndarray, start_x: int, start_y: int) -> list[tuple[int, int]]:
    height, width = mask.shape
    stack = [(start_x, start_y)]
    visited[start_y, start_x] = True
    pixels: list[tuple[int, int]] = []
    while stack:
        x, y = stack.pop()
        pixels.append((x, y))
        for nx, ny in ((x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1)):
            if 0 <= nx < width and 0 <= ny < height and mask[ny, nx] and not visited[ny, nx]:
                visited[ny, nx] = True
                stack.append((nx, ny))
    return pixels


def measure_bubble(
    gray: np.ndarray,
    cx: float,
    cy: float,
    radius: float,
    omr: dict[str, Any],
) -> dict[str, Any]:
    inner = radius * float(omr.get("inner_radius_ratio", 0.62))
    height, width = gray.shape
    x0 = max(int(cx - inner - 1), 0)
    x1 = min(int(cx + inner + 2), width)
    y0 = max(int(cy - inner - 1), 0)
    y1 = min(int(cy + inner + 2), height)
    if x1 <= x0 or y1 <= y0:
        return {"fill_ratio": 0.0, "mark_ratio": 0.0, "mean": 255.0, "classification": "blank"}

    yy, xx = np.ogrid[y0:y1, x0:x1]
    region = gray[y0:y1, x0:x1]
    disk = (xx - cx) ** 2 + (yy - cy) ** 2 <= inner ** 2
    samples = region[disk]
    if samples.size == 0:
        return {"fill_ratio": 0.0, "mark_ratio": 0.0, "mean": 255.0, "classification": "blank"}

    dark_threshold = int(omr.get("dark_threshold", 90))
    mark_threshold = int(omr.get("mark_threshold", 180))
    fill_ratio = float((samples < dark_threshold).mean())
    mark_ratio = float((samples < mark_threshold).mean())
    mean = float(samples.mean())
    classification = classify_bubble(fill_ratio, mark_ratio, omr)
    return {
        "fill_ratio": round(fill_ratio, 4),
        "mark_ratio": round(mark_ratio, 4),
        "mean": round(mean, 2),
        "classification": classification,
    }


def classify_bubble(fill_ratio: float, mark_ratio: float, omr: dict[str, Any]) -> str:
    blank_max = float(omr.get("blank_max", 0.16))
    marked_min = float(omr.get("marked_min", 0.42))
    if fill_ratio >= marked_min:
        return "marked"
    if fill_ratio <= blank_max and mark_ratio <= blank_max:
        return "blank"
    return "marginal"


def classify_contests(spec: dict[str, Any], bubbles: list[dict[str, Any]]) -> dict[str, Any]:
    by_contest: dict[str, list[dict[str, Any]]] = {contest["id"]: [] for contest in spec["contests"]}
    for bubble in bubbles:
        by_contest[bubble["contest_id"]].append(bubble)

    results: dict[str, Any] = {}
    for contest in spec["contests"]:
        items = by_contest[contest["id"]]
        marked = [item["candidate_id"] for item in items if item["classification"] == "marked"]
        marginal = [item["candidate_id"] for item in items if item["classification"] == "marginal"]
        vote_for = int(contest.get("vote_for", 1))
        if marginal:
            status = "marginal"
            selections: list[str] = []
        elif len(marked) == 0:
            status = "undervote"
            selections = []
        elif len(marked) > vote_for:
            status = "overvote"
            selections = []
        else:
            status = "valid"
            selections = marked
        results[contest["id"]] = {
            "title": contest["title"],
            "status": status,
            "selections": selections,
            "marked": marked,
            "marginal": marginal,
            "vote_for": vote_for,
        }
    return results


def ballot_status_from_contests(contests: dict[str, Any]) -> str:
    statuses = {result["status"] for result in contests.values()}
    if "marginal" in statuses or "overvote" in statuses:
        return "adjudicate"
    if statuses == {"undervote"}:
        return "blank"
    return "accepted"


def render_overlay(image: Image.Image | str | Path, interpretation: dict[str, Any]) -> Image.Image:
    """Draw OMR classifications on a copy of the scanned ballot."""
    base = _as_image(image).convert("RGB")
    draw = ImageDraw.Draw(base)
    colors = {
        "marked": (20, 140, 70),
        "blank": (90, 90, 90),
        "marginal": (196, 132, 12),
    }
    contest_status = {cid: result["status"] for cid, result in interpretation["contests"].items()}
    for bubble in interpretation["bubbles"]:
        color = colors[bubble["classification"]]
        if contest_status.get(bubble["contest_id"]) == "overvote" and bubble["classification"] == "marked":
            color = (176, 32, 32)
        radius = bubble["radius"] + 4
        x, y = bubble["image_x"], bubble["image_y"]
        draw.ellipse([x - radius, y - radius, x + radius, y + radius], outline=color, width=3)
    for _mark_id, (x, y) in interpretation["fiducials"].items():
        draw.rectangle([x - 16, y - 16, x + 16, y + 16], outline=(20, 70, 140), width=2)
    return base


def compute_homography(src: np.ndarray, dst: np.ndarray) -> np.ndarray:
    """Solve the 3x3 homography that maps spec coordinates to image coordinates."""
    rows = []
    for (x, y), (u, v) in zip(src, dst):
        rows.append([-x, -y, -1, 0, 0, 0, x * u, y * u, u])
        rows.append([0, 0, 0, -x, -y, -1, x * v, y * v, v])
    matrix = np.asarray(rows, dtype=np.float64)
    _, _, vt = np.linalg.svd(matrix)
    homography = vt[-1].reshape(3, 3)
    if abs(homography[2, 2]) < 1e-12:
        raise OmrError("degenerate fiducial homography")
    return homography / homography[2, 2]


def apply_homography(homography: np.ndarray, x: float, y: float) -> tuple[float, float]:
    vector = homography @ np.array([x, y, 1.0], dtype=np.float64)
    if abs(vector[2]) < 1e-12:
        raise OmrError("homography mapped a point to infinity")
    return float(vector[0] / vector[2]), float(vector[1] / vector[2])


def _as_gray_array(image: Image.Image | str | Path) -> np.ndarray:
    return np.asarray(_as_image(image).convert("L"), dtype=np.uint8)


def _as_image(image: Image.Image | str | Path) -> Image.Image:
    if isinstance(image, Image.Image):
        return image
    return Image.open(image)
