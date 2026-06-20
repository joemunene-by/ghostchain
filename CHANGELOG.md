# Changelog

All notable changes to ghostchain are documented in this file. The format is
based on Keep a Changelog, and this project adheres to semantic versioning.

## [0.1.0] - 2026-06-20

Initial release.

### Added

- Pure-Python Solidity static analysis engine with a comment- and string-aware
  source cleaner that preserves offsets for accurate line and column reporting.
- Ten detectors mapped to the SWC registry:
  - SWC-107 reentrancy (external call before state update)
  - SWC-115 authorization via tx.origin
  - SWC-104 unchecked low-level call return value
  - SWC-101 unchecked arithmetic on pragma below 0.8.0 without SafeMath
  - SWC-106 unprotected selfdestruct
  - SWC-116 dependence on block.timestamp
  - SWC-112 delegatecall to an untrusted target
  - SWC-103 floating (unlocked) pragma
  - SWC-110 assert used for input validation
  - SWC-100 function missing explicit visibility specifier
- Typer-based CLI with `scan`, `rules`, and `version` subcommands.
- Console, JSON, and SARIF 2.1.0 output formats.
- `--min-severity`, `--fail-on`, `--output`, and `--verbose` flags, with
  CI-friendly exit codes.
- Test suite with vulnerable and clean fixtures, false-positive guards, SARIF
  schema checks, and CLI exit-code coverage.
- GitHub Actions CI (ruff and pytest on Python 3.11 and 3.12) and a SARIF
  upload workflow for code scanning.
