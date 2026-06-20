"""Output formatters: console, JSON, and SARIF 2.1.0."""

from __future__ import annotations

import json

from rich.console import Console
from rich.table import Table

from ghostchain import __version__
from ghostchain.detectors import build_detectors
from ghostchain.findings import ScanResult, Severity

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_URI = "https://github.com/joemunene-by/ghostchain"

_SEVERITY_STYLE = {
    Severity.INFORMATIONAL: "dim",
    Severity.LOW: "cyan",
    Severity.MEDIUM: "yellow",
    Severity.HIGH: "red",
    Severity.CRITICAL: "bold red",
}


def render_console(result: ScanResult, console: Console | None = None) -> str:
    """Render a human-readable report. Returns the captured text too."""
    console = console or Console(record=True)
    if not result.findings:
        console.print("[green]No findings.[/green]")
    else:
        table = Table(title="ghostchain findings", show_lines=False, expand=False)
        table.add_column("Severity", no_wrap=True)
        table.add_column("SWC", no_wrap=True)
        table.add_column("Rule")
        table.add_column("Location", no_wrap=True)
        for f in result.findings:
            style = _SEVERITY_STYLE.get(f.severity, "")
            table.add_row(
                f"[{style}]{f.severity.label}[/{style}]",
                f.swc_id,
                f.title,
                f"{f.file}:{f.line}:{f.column}",
            )
        console.print(table)

    summary = result.to_dict()["summary"]
    counts = summary["by_severity"]
    parts = [f"{k}={v}" for k, v in counts.items() if v]
    console.print(
        f"\nScanned {summary['scanned_files']} file(s), "
        f"{summary['total_findings']} finding(s)."
        + (f" [{', '.join(parts)}]" if parts else "")
    )
    if result.errored_files:
        console.print(f"[yellow]{len(result.errored_files)} file(s) could not be analyzed.[/yellow]")
    try:
        return console.export_text()
    except Exception:  # noqa: BLE001 - console may not be recording
        return ""


def render_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2)


def render_sarif(result: ScanResult) -> str:
    return json.dumps(build_sarif(result), indent=2)


def build_sarif(result: ScanResult) -> dict:
    """Build a SARIF 2.1.0 document for ``result``."""
    detectors = build_detectors()
    rules = []
    for det in detectors:
        rules.append(
            {
                "id": det.rule_id,
                "name": det.rule_id.replace("-", " ").title().replace(" ", ""),
                "shortDescription": {"text": det.title},
                "fullDescription": {"text": det.description},
                "helpUri": det.reference,
                "properties": {
                    "swc": det.swc_id,
                    "severity": det.severity.label,
                    "tags": ["security", "solidity", det.swc_id],
                },
                "defaultConfiguration": {"level": det.severity.to_sarif_level()},
            }
        )

    results = []
    for f in result.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.to_sarif_level(),
                "message": {"text": f"{f.title}. {f.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _uri(f.file)},
                            "region": {
                                "startLine": f.line,
                                "startColumn": f.column,
                                "snippet": {"text": f.snippet},
                            },
                        }
                    }
                ],
                "properties": {"swc": f.swc_id},
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ghostchain",
                        "informationUri": TOOL_URI,
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def _uri(path: str) -> str:
    return path.replace("\\", "/")


def render(result: ScanResult, fmt: str, console: Console | None = None) -> str:
    if fmt == "console":
        return render_console(result, console=console)
    if fmt == "json":
        return render_json(result)
    if fmt == "sarif":
        return render_sarif(result)
    raise ValueError(f"unknown format: {fmt}")
