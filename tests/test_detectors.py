from __future__ import annotations

import pytest
from tests.conftest import fixture_path

from ghostchain.engine import Engine
from ghostchain.source import SourceFile

# (fixture file, expected rule_id, expected line where the issue is reported)
CASES = [
    ("reentrancy.sol", "reentrancy-external-call-before-state-write", 13),
    ("tx_origin.sol", "tx-origin-authorization", 12),
    ("unchecked_call.sol", "unchecked-low-level-call", 6),
    ("overflow.sol", "integer-overflow-pre-0.8", 2),
    ("selfdestruct.sol", "unprotected-selfdestruct", 6),
    ("timestamp.sol", "block-timestamp-dependence", None),
    ("delegatecall.sol", "arbitrary-delegatecall", 6),
    ("floating_pragma.sol", "floating-pragma", 2),
    ("assert_validation.sol", "assert-for-input-validation", 8),
    ("missing_visibility.sol", "missing-function-visibility", 7),
]


def scan_file(name: str):
    engine = Engine()
    source = SourceFile.load(fixture_path(name))
    return engine.scan_source(source)


@pytest.mark.parametrize("fixture, rule_id, line", CASES)
def test_detector_fires_on_vulnerable_fixture(fixture, rule_id, line):
    findings = scan_file(fixture)
    matched = [f for f in findings if f.rule_id == rule_id]
    assert matched, f"{rule_id} did not fire on {fixture}; got {[f.rule_id for f in findings]}"
    if line is not None:
        lines = {f.line for f in matched}
        assert line in lines, f"{rule_id} fired on lines {lines}, expected {line}"


@pytest.mark.parametrize("fixture, rule_id, line", CASES)
def test_detector_silent_on_clean_contract(fixture, rule_id, line):
    findings = scan_file("clean.sol")
    fired = [f.rule_id for f in findings if f.rule_id == rule_id]
    # The clean contract may legitimately produce nothing; assert this rule is quiet.
    assert not fired, f"{rule_id} produced a false positive on clean.sol"


def test_clean_contract_has_no_findings():
    findings = scan_file("clean.sol")
    assert findings == [], f"clean.sol should be clean, got {[f.rule_id for f in findings]}"


def test_comments_and_strings_do_not_trigger():
    findings = scan_file("comment_strings.sol")
    bad = [
        f.rule_id
        for f in findings
        if f.rule_id in {"tx-origin-authorization", "unprotected-selfdestruct"}
    ]
    assert not bad, f"patterns inside comments/strings were flagged: {bad}"


def test_overflow_silent_when_safemath_present():
    src = SourceFile.from_text(
        "x.sol",
        "pragma solidity 0.7.6;\nusing SafeMath for uint256;\ncontract C { function f(uint a) public { a = a + 1; } }",
    )
    findings = Engine().scan_source(src)
    assert not [f for f in findings if f.rule_id == "integer-overflow-pre-0.8"]


def test_overflow_silent_on_0_8():
    src = SourceFile.from_text(
        "x.sol",
        "pragma solidity 0.8.20;\ncontract C { function f(uint a) public { a = a + 1; } }",
    )
    findings = Engine().scan_source(src)
    assert not [f for f in findings if f.rule_id == "integer-overflow-pre-0.8"]


def test_selfdestruct_guarded_is_silent():
    src = SourceFile.from_text(
        "x.sol",
        "pragma solidity 0.8.20;\ncontract C {\n function kill(address payable a) external onlyOwner {\n selfdestruct(a);\n }\n}",
    )
    findings = Engine().scan_source(src)
    assert not [f for f in findings if f.rule_id == "unprotected-selfdestruct"]
