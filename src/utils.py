"""Shared helpers used across SecureLog Analyzer modules."""

from __future__ import annotations

from pathlib import Path
from typing import Mapping


def sort_counts(counts: Mapping[str, int]) -> dict[str, int]:
    """Order counts by descending count, then by key."""
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))


def filter_counts(counts: Mapping[str, int], minimum: int) -> dict[str, int]:
    """Keep entries whose count reaches ``minimum``, ordered by count."""
    return {
        key: count
        for key, count in sort_counts(counts).items()
        if count >= minimum
    }


def prepare_output_path(output_path: Path) -> Path:
    """Create the parent directory of an output file and return the path."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    return output_path
