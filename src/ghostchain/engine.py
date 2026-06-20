"""Scan engine: discovers files, runs detectors, aggregates findings."""

from __future__ import annotations

import logging
import os
from collections.abc import Iterable

from ghostchain.detectors import Detector, build_detectors
from ghostchain.findings import Finding, ScanResult
from ghostchain.source import SourceFile

logger = logging.getLogger("ghostchain")

SOLIDITY_EXTENSIONS = (".sol",)


def discover_files(path: str) -> list[str]:
    """Return the list of Solidity files at ``path`` (file or directory)."""
    if os.path.isfile(path):
        return [path]
    if os.path.isdir(path):
        found: list[str] = []
        for root, _dirs, files in os.walk(path):
            for name in sorted(files):
                if name.endswith(SOLIDITY_EXTENSIONS):
                    found.append(os.path.join(root, name))
        return sorted(found)
    raise FileNotFoundError(f"path not found: {path}")


class Engine:
    """Runs every detector against every discovered source file."""

    def __init__(self, detectors: Iterable[Detector] | None = None) -> None:
        self.detectors: list[Detector] = list(detectors) if detectors is not None else build_detectors()

    def scan_path(self, path: str) -> ScanResult:
        result = ScanResult()
        for file_path in discover_files(path):
            try:
                source = SourceFile.load(file_path)
            except OSError as exc:
                logger.warning("could not read %s: %s", file_path, exc)
                result.errored_files.append((file_path, str(exc)))
                continue
            result.scanned_files.append(file_path)
            try:
                result.findings.extend(self.scan_source(source))
            except Exception as exc:  # noqa: BLE001 - keep scanning other files
                logger.warning("error analyzing %s: %s", file_path, exc)
                result.errored_files.append((file_path, str(exc)))
        result.findings.sort(key=lambda f: (f.file, f.line, f.column, f.rule_id))
        return result

    def scan_source(self, source: SourceFile) -> list[Finding]:
        findings: list[Finding] = []
        for detector in self.detectors:
            try:
                findings.extend(detector.analyze(source))
            except Exception as exc:  # noqa: BLE001 - isolate detector failures
                logger.warning(
                    "detector %s failed on %s: %s",
                    detector.rule_id,
                    source.path,
                    exc,
                )
        return findings
