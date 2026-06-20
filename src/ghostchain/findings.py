"""Core data types: severity levels and findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Ordered severity levels. Higher value means more severe."""

    INFORMATIONAL = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def from_label(cls, label: str) -> Severity:
        try:
            return cls[label.strip().upper()]
        except KeyError as exc:
            valid = ", ".join(s.label for s in cls)
            raise ValueError(f"unknown severity '{label}'. valid: {valid}") from exc

    def to_sarif_level(self) -> str:
        """Map a severity onto a SARIF result level."""
        if self >= Severity.HIGH:
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        if self == Severity.LOW:
            return "warning"
        return "note"


@dataclass(frozen=True)
class Finding:
    """A single detected issue at a concrete location."""

    swc_id: str
    rule_id: str
    title: str
    severity: Severity
    file: str
    line: int
    column: int
    snippet: str
    description: str
    remediation: str
    reference: str = ""

    def to_dict(self) -> dict:
        return {
            "swc_id": self.swc_id,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "description": self.description,
            "remediation": self.remediation,
            "reference": self.reference,
        }


@dataclass
class ScanResult:
    """Aggregated output of a scan over one or more files."""

    findings: list[Finding] = field(default_factory=list)
    scanned_files: list[str] = field(default_factory=list)
    errored_files: list[tuple[str, str]] = field(default_factory=list)

    def filter_min_severity(self, minimum: Severity) -> ScanResult:
        return ScanResult(
            findings=[f for f in self.findings if f.severity >= minimum],
            scanned_files=self.scanned_files,
            errored_files=self.errored_files,
        )

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(f.severity for f in self.findings)

    def has_at_or_above(self, threshold: Severity) -> bool:
        return any(f.severity >= threshold for f in self.findings)

    def to_dict(self) -> dict:
        counts: dict[str, int] = {s.label: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.label] += 1
        return {
            "tool": "ghostchain",
            "version": _version(),
            "summary": {
                "scanned_files": len(self.scanned_files),
                "errored_files": len(self.errored_files),
                "total_findings": len(self.findings),
                "by_severity": counts,
            },
            "findings": [f.to_dict() for f in self.findings],
            "errors": [{"file": path, "error": msg} for path, msg in self.errored_files],
        }


def _version() -> str:
    from ghostchain import __version__

    return __version__
