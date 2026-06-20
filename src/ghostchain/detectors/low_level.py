"""Low-level call detectors.

- SWC-104: unchecked low-level call return value.
- SWC-112: delegatecall to a user-controlled / arbitrary address.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from ghostchain.detectors.base import Detector
from ghostchain.findings import Finding, Severity
from ghostchain.source import SourceFile

# A low-level call/send whose boolean success value must be checked.
_LOW_LEVEL_CALL = re.compile(
    r"\.\s*(call|send|delegatecall|staticcall|callcode)\s*"
    r"(\{[^}]*\})?\s*(\.\s*value\s*\([^)]*\))?\s*\(",
)
_DELEGATECALL = re.compile(r"\.\s*delegatecall\s*(\{[^}]*\})?\s*\(")


def _statement_is_checked(cleaned: str, call_start: int) -> bool:
    """Heuristic: is the call result captured or used in a condition?

    We look at the text immediately preceding the receiver expression on the
    same statement. The statement starts after the previous ``;`` or ``{``.
    """
    stmt_begin = max(
        cleaned.rfind(";", 0, call_start),
        cleaned.rfind("{", 0, call_start),
        cleaned.rfind("}", 0, call_start),
    )
    prefix = cleaned[stmt_begin + 1 : call_start]
    stripped = prefix.strip()
    # Assigned to a variable (bool ok = ...; (ok, ) = ...; ok = ...).
    if "=" in stripped:
        return True
    # Used inside require/assert/if condition.
    if re.search(r"\b(require|assert|if|while)\b", stripped):
        return True
    # Returned directly.
    return bool(re.match(r"return\b", stripped))


class UncheckedCallReturnDetector(Detector):
    rule_id = "unchecked-low-level-call"
    swc_id = "SWC-104"
    title = "Unchecked low-level call return value"
    severity = Severity.MEDIUM
    description = (
        "A low-level call (.call, .send, .delegatecall, .staticcall, .callcode) "
        "returns a boolean success flag that is not checked. If the call fails, "
        "execution continues as if it succeeded, which can leave the contract in "
        "an inconsistent state."
    )
    remediation = (
        "Capture and check the returned success boolean, for example "
        "(bool ok, ) = target.call(data); require(ok, \"call failed\"); or prefer "
        "a high-level typed call where appropriate."
    )

    def analyze(self, source: SourceFile) -> Iterator[Finding]:
        cleaned = source.cleaned
        for match in _LOW_LEVEL_CALL.finditer(cleaned):
            verb = match.group(1)
            if verb in {"staticcall"}:
                # staticcall is read-only; unchecked is lower risk and noisier.
                continue
            if _statement_is_checked(cleaned, match.start()):
                continue
            yield self.make_finding(source, match.start())


class DelegatecallDetector(Detector):
    rule_id = "arbitrary-delegatecall"
    swc_id = "SWC-112"
    title = "Delegatecall to untrusted target"
    severity = Severity.HIGH
    description = (
        "delegatecall executes the target's code in the context of the calling "
        "contract, sharing its storage and balance. When the target address is "
        "derived from function input or otherwise attacker-influenced, this lets "
        "an attacker run arbitrary code against the contract's own state."
    )
    remediation = (
        "Only delegatecall to fixed, trusted, audited library addresses. Never "
        "delegatecall to an address supplied by the caller. If upgradeability is "
        "required, use a vetted proxy pattern with a controlled implementation "
        "slot."
    )

    def analyze(self, source: SourceFile) -> Iterator[Finding]:
        for match in _DELEGATECALL.finditer(source.cleaned):
            yield self.make_finding(source, match.start())
