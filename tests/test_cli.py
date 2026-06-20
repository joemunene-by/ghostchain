from __future__ import annotations

import json

from tests.conftest import FIXTURE_DIR, fixture_path
from typer.testing import CliRunner

from ghostchain.cli import app

runner = CliRunner()


def test_version():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "ghostchain" in result.stdout


def test_rules_lists_detectors():
    result = runner.invoke(app, ["rules"])
    assert result.exit_code == 0
    assert "SWC-107" in result.stdout
    assert "SWC-115" in result.stdout


def test_scan_console_default_fail_on_high_exits_nonzero():
    # selfdestruct fixture has a critical finding, default --fail-on is high.
    result = runner.invoke(app, ["scan", fixture_path("selfdestruct.sol")])
    assert result.exit_code == 1


def test_scan_clean_exits_zero():
    result = runner.invoke(app, ["scan", fixture_path("clean.sol")])
    assert result.exit_code == 0


def test_fail_on_critical_ignores_high():
    # tx_origin is HIGH; with --fail-on critical it should not gate.
    result = runner.invoke(
        app, ["scan", fixture_path("tx_origin.sol"), "--fail-on", "critical"]
    )
    assert result.exit_code == 0


def test_min_severity_filters(tmp_path):
    out = tmp_path / "out.json"
    result = runner.invoke(
        app,
        [
            "scan",
            fixture_path("floating_pragma.sol"),
            "--format",
            "json",
            "--min-severity",
            "high",
            "--output",
            str(out),
            "--fail-on",
            "critical",
        ],
    )
    assert result.exit_code == 0
    data = json.loads(out.read_text())
    # floating pragma is LOW, filtered out by --min-severity high.
    assert data["summary"]["total_findings"] == 0


def test_scan_directory_json_output(tmp_path):
    out = tmp_path / "report.json"
    result = runner.invoke(
        app,
        [
            "scan",
            FIXTURE_DIR,
            "--format",
            "json",
            "--output",
            str(out),
            "--fail-on",
            "critical",
        ],
    )
    # Directory contains a critical (selfdestruct) so exit is 1.
    assert result.exit_code == 1
    data = json.loads(out.read_text())
    assert data["summary"]["total_findings"] > 0
    assert data["summary"]["scanned_files"] >= 10


def test_scan_sarif_output(tmp_path):
    out = tmp_path / "report.sarif"
    result = runner.invoke(
        app,
        [
            "scan",
            fixture_path("reentrancy.sol"),
            "--format",
            "sarif",
            "--output",
            str(out),
            "--fail-on",
            "critical",
        ],
    )
    assert result.exit_code == 0
    doc = json.loads(out.read_text())
    assert doc["version"] == "2.1.0"


def test_invalid_format_rejected():
    result = runner.invoke(app, ["scan", fixture_path("clean.sol"), "--format", "xml"])
    assert result.exit_code != 0


def test_missing_path_exit_code_2():
    result = runner.invoke(app, ["scan", "/no/such/path.sol"])
    assert result.exit_code == 2
