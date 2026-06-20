"""Access-control and authorization detectors.

- SWC-115: tx.origin used for authorization.
- SWC-106: unprotected selfdestruct / suicide.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from ghostchain.detectors.base import Detector
from ghostchain.findings import Finding, Severity
from ghostchain.source import SourceFile

_TX_ORIGIN = re.compile(r"\btx\s*\.\s*origin\b")
# tx.origin used in a comparison or require/if, i.e. an authorization check.
_TX_ORIGIN_AUTH = re.compile(
    r"\btx\s*\.\s*origin\b\s*(==|!=)|(==|!=)\s*tx\s*\.\s*origin\b"
)
_SELFDESTRUCT = re.compile(r"\b(selfdestruct|suicide)\s*\(")
_MODIFIER_GUARD = re.compile(
    r"\b(onlyOwner|onlyAdmin|onlyRole|requireOwner|auth|onlyGovernance)\b",
    re.IGNORECASE,
)
_FUNCTION = re.compile(r"\bfunction\b")


def _enclosing_function_header(cleaned: str, offset: int) -> str:
    """Return the text of the function signature line enclosing ``offset``."""
    fn = None
    for match in _FUNCTION.finditer(cleaned, 0, offset):
        fn = match
    if fn is None:
        return ""
    brace = cleaned.find("{", fn.end())
    if brace == -1:
        brace = offset
    return cleaned[fn.start() : brace]


class TxOriginAuthDetector(Detector):
    rule_id = "tx-origin-authorization"
    swc_id = "SWC-115"
    title = "Authorization via tx.origin"
    severity = Severity.HIGH
    description = (
        "tx.origin returns the original external account that started the "
        "transaction, not the immediate caller. Using it for authorization lets a "
        "malicious intermediary contract forward a victim's transaction and pass "
        "the check, enabling phishing-style privilege escalation."
    )
    remediation = (
        "Use msg.sender for authorization checks. Reserve tx.origin for the rare "
        "cases where you specifically need the transaction originator and "
        "understand the phishing risk."
    )

    def analyze(self, source: SourceFile) -> Iterator[Finding]:
        for match in _TX_ORIGIN_AUTH.finditer(source.cleaned):
            yield self.make_finding(source, match.start())


class UnprotectedSelfdestructDetector(Detector):
    rule_id = "unprotected-selfdestruct"
    swc_id = "SWC-106"
    title = "Unprotected selfdestruct"
    severity = Severity.CRITICAL
    description = (
        "A selfdestruct (or legacy suicide) call appears in a function with no "
        "apparent access-control guard. Any caller could destroy the contract and "
        "forward its balance to an arbitrary address."
    )
    remediation = (
        "Restrict selfdestruct to a trusted role using an access-control modifier "
        "(for example onlyOwner) or remove it entirely. Note selfdestruct is "
        "deprecated and its semantics changed after EIP-6780."
    )

    def analyze(self, source: SourceFile) -> Iterator[Finding]:
        cleaned = source.cleaned
        for match in _SELFDESTRUCT.finditer(cleaned):
            header = _enclosing_function_header(cleaned, match.start())
            if _MODIFIER_GUARD.search(header):
                continue
            yield self.make_finding(source, match.start())
