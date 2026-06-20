"""SWC-107: Reentrancy.

Heuristic: within a single function body, flag an external value-bearing call
(``.call{value: ...}``, ``.call.value(...)``, ``.send(...)``, ``.transfer(...)``
on a low-level path, or an explicit ``.call(...)``) that is followed by a state
update (an assignment to a storage-looking variable, including compound
assignments such as ``-=``). The classic reentrancy bug is performing the
external interaction before updating internal accounting (violating the
checks-effects-interactions ordering).
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from ghostchain.detectors.base import Detector
from ghostchain.findings import Finding, Severity
from ghostchain.source import SourceFile

# An external call that moves value or invokes arbitrary code.
_EXTERNAL_CALL = re.compile(
    r"""
    \.\s*call\s*(\{[^}]*\})?\s*(\.\s*value\s*\([^)]*\))?\s*\(   # addr.call{...}( or addr.call.value(...)(
    | \.\s*send\s*\(
    | \.\s*transfer\s*\(
    """,
    re.VERBOSE,
)

# A state mutation: identifier (optionally indexed / member) assignment.
_STATE_WRITE = re.compile(
    r"\b([A-Za-z_]\w*)\s*(\[[^\]]*\]|\.\w+)*\s*(=|[+\-*/]=)(?!=)",
)

_FUNCTION = re.compile(r"\bfunction\b")


def _find_blocks(cleaned: str) -> Iterator[tuple[int, int]]:
    """Yield (start, end) offsets of each top-level function body ``{...}``."""
    for fn in _FUNCTION.finditer(cleaned):
        brace = cleaned.find("{", fn.end())
        if brace == -1:
            continue
        depth = 0
        i = brace
        while i < len(cleaned):
            c = cleaned[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    yield brace, i
                    break
            i += 1


class ReentrancyDetector(Detector):
    rule_id = "reentrancy-external-call-before-state-write"
    swc_id = "SWC-107"
    title = "Reentrancy: external call before state update"
    severity = Severity.HIGH
    description = (
        "An external call that transfers value or invokes untrusted code occurs "
        "before internal state is updated. A malicious callee can re-enter the "
        "function and observe stale state, enabling repeated withdrawals or other "
        "double-spend style attacks."
    )
    remediation = (
        "Apply the checks-effects-interactions pattern: update all internal state "
        "before making external calls. Consider a reentrancy guard such as "
        "OpenZeppelin ReentrancyGuard (nonReentrant) for additional defense."
    )

    def analyze(self, source: SourceFile) -> Iterator[Finding]:
        cleaned = source.cleaned
        for start, end in _find_blocks(cleaned):
            body = cleaned[start:end]
            call = _EXTERNAL_CALL.search(body)
            if not call:
                continue
            call_offset = start + call.start()
            after = cleaned[call_offset:end]
            write = _STATE_WRITE.search(after)
            if write:
                yield self.make_finding(source, call_offset)
