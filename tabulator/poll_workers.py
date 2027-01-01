"""Poll-worker full-name checks for Republic Ballot OS sign-off screens."""

from __future__ import annotations

import re

FULL_NAME_PATTERN = re.compile(r"^[A-Za-z][A-Za-z .'-]{1,78}[A-Za-z.]$")


class PollWorkerError(ValueError):
    """Raised when poll-worker names are missing, incomplete, or not distinct."""


def normalize_full_name(value: str | None) -> str:
    return " ".join(str(value or "").split())


def validate_full_name(value: str | None, *, label: str) -> str:
    name = normalize_full_name(value)
    if not name:
        raise PollWorkerError(f"{label} must enter a full name")
    parts = name.split(" ")
    if len(parts) < 2:
        raise PollWorkerError(f"{label} must enter a first name and a last name")
    if not FULL_NAME_PATTERN.match(name):
        raise PollWorkerError(
            f"{label} must use letters, spaces, hyphens, apostrophes, or periods only"
        )
    return name


def validate_two_full_names(worker_1: str | None, worker_2: str | None) -> tuple[str, str]:
    first = validate_full_name(worker_1, label="Poll worker 1")
    second = validate_full_name(worker_2, label="Poll worker 2")
    if first.casefold() == second.casefold():
        raise PollWorkerError("Two different poll workers must each enter their own full name")
    return first, second
