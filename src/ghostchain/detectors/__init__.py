"""Detector registry."""

from __future__ import annotations

from ghostchain.detectors.access_control import (
    TxOriginAuthDetector,
    UnprotectedSelfdestructDetector,
)
from ghostchain.detectors.base import Detector
from ghostchain.detectors.low_level import (
    DelegatecallDetector,
    UncheckedCallReturnDetector,
)
from ghostchain.detectors.misc import (
    AssertValidationDetector,
    MissingVisibilityDetector,
    TimestampDependenceDetector,
)
from ghostchain.detectors.pragma import (
    FloatingPragmaDetector,
    IntegerOverflowDetector,
)
from ghostchain.detectors.reentrancy import ReentrancyDetector

ALL_DETECTORS: list[type[Detector]] = [
    ReentrancyDetector,
    TxOriginAuthDetector,
    UncheckedCallReturnDetector,
    IntegerOverflowDetector,
    UnprotectedSelfdestructDetector,
    TimestampDependenceDetector,
    DelegatecallDetector,
    FloatingPragmaDetector,
    AssertValidationDetector,
    MissingVisibilityDetector,
]


def build_detectors() -> list[Detector]:
    """Instantiate the full detector set."""
    return [cls() for cls in ALL_DETECTORS]


__all__ = ["ALL_DETECTORS", "Detector", "build_detectors"]
