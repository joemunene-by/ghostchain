"""Helpers for reasoning about Solidity ``pragma solidity`` version constraints."""

from __future__ import annotations

import re

_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def parse_version(text: str) -> tuple[int, int, int] | None:
    match = _VERSION_RE.search(text)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def is_below_0_8_0(version: tuple[int, int, int]) -> bool:
    """True when ``version`` predates the 0.8.0 built-in overflow checks."""
    return version < (0, 8, 0)
