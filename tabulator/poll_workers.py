"""Poll-worker full-name checks for Republic Ballot OS sign-off screens."""

from __future__ import annotations

import unicodedata

ALLOWED_NAME_PUNCTUATION = {" ", "-", "'", "’", "."}


class PollWorkerError(ValueError):
    """Raised when poll-worker names are missing, incomplete, or not distinct."""


def normalize_full_name(value: str | None) -> str:
    text = unicodedata.normalize("NFC", str(value or ""))
    return " ".join(text.split())


def _name_characters_ok(name: str) -> bool:
    if not name:
        return False
    if not name[0].isalpha() or not (name[-1].isalpha() or name[-1] == "."):
        return False
    for char in name:
        if char in ALLOWED_NAME_PUNCTUATION:
            continue
        if char.isalpha():
            continue
        return False
    return True


def validate_full_name(value: str | None, *, label: str) -> str:
    name = normalize_full_name(value)
    if not name:
        raise PollWorkerError(f"{label} must enter a full name")
    parts = name.split(" ")
    if len(parts) < 2:
        raise PollWorkerError(f"{label} must enter a first name and a last name")
    if any(char.isdigit() or unicodedata.category(char).startswith("C") for char in name):
        raise PollWorkerError(
            f"{label} must use letters, spaces, hyphens, apostrophes, or periods only"
        )
    if not _name_characters_ok(name):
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
