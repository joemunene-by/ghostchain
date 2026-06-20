from __future__ import annotations

import os

import pytest

FIXTURE_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "contracts")


@pytest.fixture
def fixture_dir() -> str:
    return FIXTURE_DIR


def fixture_path(name: str) -> str:
    return os.path.join(FIXTURE_DIR, name)
