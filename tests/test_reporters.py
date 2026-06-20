from __future__ import annotations

import json

from tests.conftest import fixture_path

from ghostchain.engine import Engine
from ghostchain.reporters import build_sarif, render_json, render_sarif
from ghostchain.source import SourceFile


def scan(name: str):
    return Engine().scan_path(fixture_path(name))


def test_json_round_trips():
    result = scan("tx_origin.sol")
    text = render_json(result)
    data = json.loads(text)
    assert data["tool"] == "ghostchain"
    assert data["summary"]["total_findings"] == len(result.findings)
    assert data["findings"][0]["swc_id"].startswith("SWC-")


def test_sarif_structure_is_valid():
    result = scan("reentrancy.sol")
    doc = build_sarif(result)
    assert doc["version"] == "2.1.0"
    assert "$schema" in doc
    assert isinstance(doc["runs"], list) and doc["runs"]
    run = doc["runs"][0]

    driver = run["tool"]["driver"]
    assert driver["name"] == "ghostchain"
    assert driver["rules"], "driver.rules must be populated"
    rule_ids = {r["id"] for r in driver["rules"]}
    for rule in driver["rules"]:
        assert rule["id"]
        assert rule["shortDescription"]["text"]
        assert "level" in rule["defaultConfiguration"]

    assert run["results"], "expected at least one result"
    for res in run["results"]:
        assert res["ruleId"] in rule_ids
        assert res["level"] in {"error", "warning", "note", "none"}
        assert res["message"]["text"]
        region = res["locations"][0]["physicalLocation"]["region"]
        assert region["startLine"] >= 1
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_sarif_renders_to_json():
    result = scan("clean.sol")
    text = render_sarif(result)
    doc = json.loads(text)
    assert doc["runs"][0]["results"] == []
    # Rules are always advertised even with zero results.
    assert doc["runs"][0]["tool"]["driver"]["rules"]


def test_render_console_returns_text():
    from rich.console import Console

    from ghostchain.reporters import render_console

    result = scan("selfdestruct.sol")
    text = render_console(result, console=Console(record=True))
    assert "ghostchain" in text or "finding" in text.lower()


def test_unparseable_file_reported_and_continues(tmp_path):
    bad = tmp_path / "weird.sol"
    bad.write_bytes(b"\xff\xfe garbage selfdestruct(\x00 unterminated")
    src = SourceFile.load(str(bad))
    # Should not raise.
    Engine().scan_source(src)
