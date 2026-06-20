"""Command-line interface for ghostchain."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from ghostchain import __version__
from ghostchain.detectors import build_detectors
from ghostchain.engine import Engine
from ghostchain.findings import Severity
from ghostchain.reporters import render

app = typer.Typer(
    add_completion=False,
    help="Static analysis security auditor for Solidity smart contracts.",
    no_args_is_help=True,
)

console = Console()
err_console = Console(stderr=True)

_FORMATS = {"console", "json", "sarif"}


def _configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )


def _parse_severity(value: str, flag: str) -> Severity:
    try:
        return Severity.from_label(value)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint=flag) from exc


@app.command()
def scan(
    path: str = typer.Argument(..., help="A .sol file or a directory to scan recursively."),
    fmt: str = typer.Option(
        "console", "--format", "-f", help="Output format: console, json, or sarif."
    ),
    min_severity: str = typer.Option(
        "informational", "--min-severity", help="Only report findings at or above this severity."
    ),
    fail_on: str = typer.Option(
        "high", "--fail-on", help="Exit non-zero if any finding is at or above this severity."
    ),
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Write the report to this file instead of stdout."
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging."),
) -> None:
    """Scan a file or directory and report security findings."""
    _configure_logging(verbose)

    if fmt not in _FORMATS:
        raise typer.BadParameter(
            f"unknown format '{fmt}'. valid: {', '.join(sorted(_FORMATS))}", param_hint="--format"
        )
    minimum = _parse_severity(min_severity, "--min-severity")
    threshold = _parse_severity(fail_on, "--fail-on")

    engine = Engine()
    try:
        result = engine.scan_path(path)
    except FileNotFoundError as exc:
        err_console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    result = result.filter_min_severity(minimum)

    if output is not None:
        text = render(result, fmt)
        output.write_text(text, encoding="utf-8")
        err_console.print(f"Wrote {fmt} report to {output}")
        if fmt != "console":
            # Still give the operator a quick console summary.
            render(result, "console", console=console)
    else:
        if fmt == "console":
            render(result, "console", console=console)
        else:
            console.print_json(render(result, fmt)) if fmt == "json" else console.print(
                render(result, fmt), soft_wrap=True
            )

    if result.has_at_or_above(threshold):
        raise typer.Exit(code=1)


@app.command()
def rules() -> None:
    """List the supported detectors."""
    table = Table(title="ghostchain detectors")
    table.add_column("SWC", no_wrap=True)
    table.add_column("Rule ID", no_wrap=True)
    table.add_column("Title")
    table.add_column("Severity", no_wrap=True)
    for det in build_detectors():
        table.add_row(det.swc_id, det.rule_id, det.title, det.severity.label)
    console.print(table)


@app.command()
def version() -> None:
    """Print the ghostchain version."""
    console.print(f"ghostchain {__version__}")


def main() -> None:  # pragma: no cover - thin wrapper
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
