"""Pragma and arithmetic detectors.

- SWC-103: floating / unlocked pragma.
- SWC-101: integer overflow/underflow risk on pragma < 0.8.0 without SafeMath.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from ghostchain.detectors.base import Detector
from ghostchain.findings import Finding, Severity
from ghostchain.source import SourceFile
from ghostchain.version_utils import is_below_0_8_0, parse_version

_PRAGMA = re.compile(r"pragma\s+solidity([^;]*);")
_FLOATING = re.compile(r"[\^>~]|>=")
_ARITH = re.compile(r"(?<![=!<>])(\+|-|\*)(?!=)|[+\-*]=")
_SAFEMATH = re.compile(r"\b(SafeMath|using\s+SafeMath)\b")
_UNCHECKED = re.compile(r"\bunchecked\b")


class FloatingPragmaDetector(Detector):
    rule_id = "floating-pragma"
    swc_id = "SWC-103"
    title = "Floating (unlocked) pragma"
    severity = Severity.LOW
    description = (
        "The Solidity version pragma is not locked to a specific version (it uses "
        "a caret, comparison, or range operator). Contracts may then be compiled "
        "with a different compiler version than the one they were tested and "
        "audited against, introducing subtle behavioral or bytecode differences."
    )
    remediation = (
        "Lock the pragma to the exact version used for testing and deployment, "
        "for example pragma solidity 0.8.24; rather than ^0.8.0."
    )

    def analyze(self, source: SourceFile) -> Iterator[Finding]:
        for match in _PRAGMA.finditer(source.cleaned):
            constraint = match.group(1)
            if _FLOATING.search(constraint):
                yield self.make_finding(source, match.start())


class IntegerOverflowDetector(Detector):
    rule_id = "integer-overflow-pre-0.8"
    swc_id = "SWC-101"
    title = "Unchecked arithmetic on pragma below 0.8.0"
    severity = Severity.MEDIUM
    description = (
        "The contract targets a Solidity version below 0.8.0, where arithmetic "
        "does not revert on overflow or underflow, and no SafeMath usage was "
        "detected. Arithmetic on untrusted values can silently wrap, corrupting "
        "balances or accounting."
    )
    remediation = (
        "Upgrade to Solidity 0.8.0 or later for built-in checked arithmetic, or "
        "use a vetted SafeMath library for all arithmetic on the older compiler."
    )

    def analyze(self, source: SourceFile) -> Iterator[Finding]:
        versions = [parse_version(m.group(1)) for m in _PRAGMA.finditer(source.cleaned)]
        versions = [v for v in versions if v is not None]
        if not versions:
            return
        if not all(is_below_0_8_0(v) for v in versions):
            return
        if _SAFEMATH.search(source.cleaned):
            return
        arith = _ARITH.search(source.cleaned)
        if arith and not _UNCHECKED.search(source.cleaned):
            # Anchor the finding at the pragma so the report points at the cause.
            pragma = _PRAGMA.search(source.cleaned)
            offset = pragma.start() if pragma else arith.start()
            yield self.make_finding(source, offset)
