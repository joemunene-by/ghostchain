"""Remaining detectors.

- SWC-116: block.timestamp / now used for critical logic.
- SWC-110 (related): assert used for input validation (nice-to-have).
- SWC-100 (related): function with no explicit visibility specifier (older style).
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from ghostchain.detectors.base import Detector
from ghostchain.findings import Finding, Severity
from ghostchain.source import SourceFile

_TIMESTAMP = re.compile(r"\b(block\s*\.\s*timestamp|now)\b")
# Timestamp feeding a comparison/condition is the higher-risk "critical logic" case.
_TIMESTAMP_LOGIC = re.compile(
    r"\b(block\s*\.\s*timestamp|now)\b\s*(==|!=|<=|>=|<|>|\+|-|\*|%)"
    r"|(==|!=|<=|>=|<|>|\+|-|\*|%)\s*(block\s*\.\s*timestamp|now)\b"
)
_RANDOM_CONTEXT = re.compile(r"\b(random|rand|winner|seed|lottery|jackpot|roll|dice)\b", re.IGNORECASE)

_ASSERT_INPUT = re.compile(r"\bassert\s*\(")
_VISIBILITY = re.compile(r"\b(public|private|internal|external)\b")
_FUNCTION_DECL = re.compile(
    r"\bfunction\s+[A-Za-z_]\w*\s*\([^;{]*?\)([^;{]*?)(\{|;)",
    re.DOTALL,
)
_NOW_KEYWORD = re.compile(r"\bnow\b")


class TimestampDependenceDetector(Detector):
    rule_id = "block-timestamp-dependence"
    swc_id = "SWC-116"
    title = "Dependence on block.timestamp"
    severity = Severity.MEDIUM
    description = (
        "block.timestamp (or the legacy alias now) is used in conditional or "
        "arithmetic logic. Miners and validators can nudge the block timestamp "
        "within a tolerance, so using it for randomness or tight deadline checks "
        "can be manipulated."
    )
    remediation = (
        "Avoid block.timestamp for randomness; use a commit-reveal scheme or an "
        "oracle such as Chainlink VRF. For deadlines, allow a tolerance margin and "
        "never rely on exact timestamp equality."
    )

    def analyze(self, source: SourceFile) -> Iterator[Finding]:
        cleaned = source.cleaned
        random_context = _RANDOM_CONTEXT.search(cleaned) is not None
        for match in _TIMESTAMP_LOGIC.finditer(cleaned):
            yield self.make_finding(source, match.start())
        if random_context:
            # Also flag bare timestamp reads when the file looks randomness-related.
            for match in _TIMESTAMP.finditer(cleaned):
                if _TIMESTAMP_LOGIC.match(cleaned, match.start()):
                    continue
                yield self.make_finding(source, match.start())


class AssertValidationDetector(Detector):
    rule_id = "assert-for-input-validation"
    swc_id = "SWC-110"
    title = "assert used for input validation"
    severity = Severity.LOW
    description = (
        "assert is intended for checking invariants that should never be false. "
        "Using it to validate untrusted inputs consumes all remaining gas on "
        "failure (pre-0.8.0 via invalid opcode) and signals a panic rather than a "
        "recoverable error."
    )
    remediation = (
        "Use require(condition, message) to validate inputs and external "
        "conditions. Reserve assert for internal invariants and post-conditions."
    )

    def analyze(self, source: SourceFile) -> Iterator[Finding]:
        # Flag assert() that references a function parameter-like lowercase ident
        # involving a comparison with caller-influenced terms (msg., amount, etc.).
        cleaned = source.cleaned
        for match in _ASSERT_INPUT.finditer(cleaned):
            end = cleaned.find(")", match.end())
            if end == -1:
                continue
            inner = cleaned[match.end() : end]
            if re.search(r"\b(msg\s*\.|amount|value|input|_\w+)\b", inner):
                yield self.make_finding(source, match.start())


class MissingVisibilityDetector(Detector):
    rule_id = "missing-function-visibility"
    swc_id = "SWC-100"
    title = "Function missing explicit visibility specifier"
    severity = Severity.LOW
    description = (
        "A function declaration has no explicit visibility specifier. In older "
        "Solidity versions such functions defaulted to public, unintentionally "
        "exposing internal logic. Explicit visibility prevents accidental "
        "external exposure."
    )
    remediation = (
        "Always declare an explicit visibility (public, external, internal, or "
        "private) on every function."
    )

    def analyze(self, source: SourceFile) -> Iterator[Finding]:
        cleaned = source.cleaned
        for match in _FUNCTION_DECL.finditer(cleaned):
            tail = match.group(1)
            # Skip constructors / fallback / receive shorthand declarations.
            if _VISIBILITY.search(tail):
                continue
            # Modifiers and constructor keyword still imply intent; keep it simple
            # and only flag plain "function name(...) {".
            yield self.make_finding(source, match.start())
