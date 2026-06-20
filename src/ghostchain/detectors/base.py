"""Detector base class and shared helpers."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ghostchain.findings import Finding, Severity
from ghostchain.source import SourceFile

SWC_BASE_URL = "https://swcregistry.io/docs/SWC-"


class Detector:
    """Base class for all detectors.

    Subclasses set the class attributes below and implement :meth:`analyze`,
    yielding :class:`Finding` objects. Use :meth:`make_finding` so that location
    and metadata are filled in consistently.
    """

    rule_id: str = ""
    swc_id: str = ""
    title: str = ""
    severity: Severity = Severity.MEDIUM
    description: str = ""
    remediation: str = ""

    def analyze(self, source: SourceFile) -> Iterator[Finding]:  # pragma: no cover
        raise NotImplementedError

    @property
    def reference(self) -> str:
        if self.swc_id.startswith("SWC-"):
            return f"{SWC_BASE_URL}{self.swc_id[4:]}"
        return ""

    def make_finding(self, source: SourceFile, offset: int) -> Finding:
        line = source.line_of(offset)
        return Finding(
            swc_id=self.swc_id,
            rule_id=self.rule_id,
            title=self.title,
            severity=self.severity,
            file=source.path,
            line=line,
            column=source.column_of(offset),
            snippet=source.snippet(line),
            description=self.description,
            remediation=self.remediation,
            reference=self.reference,
        )

    @staticmethod
    def finditer(pattern: re.Pattern[str], text: str) -> Iterator[re.Match[str]]:
        yield from pattern.finditer(text)
