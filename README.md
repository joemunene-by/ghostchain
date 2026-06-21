<p align="center">
  <img src="assets/logo.svg" width="120" height="120" alt="ghostchain logo">
</p>

<h1 align="center">ghostchain</h1>

<!-- ghostsuite-badges -->
<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org"><img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+"></a>
  <a href="https://github.com/joemunene-by/ghostsuite"><img src="https://img.shields.io/badge/part%20of-GhostSuite-6f42c1" alt="Part of GhostSuite"></a>
</p>
<!-- /ghostsuite-badges -->

ghostchain is a static analysis security auditor for Solidity smart contracts.
It scans `.sol` source for well-known vulnerability patterns, maps each finding
to the [SWC registry](https://swcregistry.io/) (Smart Contract Weakness
Classification), and reports results with severity, exact location, a code
snippet, and remediation guidance. It emits console, JSON, and SARIF 2.1.0
output, so it slots directly into GitHub code scanning.

ghostchain is pure Python. It does not require `solc` or any external compiler,
which keeps it self-contained and CI-friendly. The analysis is a comment- and
string-aware lexer plus line-accurate pattern detectors, so findings point at
real code and not at text inside comments or string literals.

## Supported detectors

| SWC | Rule | Title | Severity |
|-----|------|-------|----------|
| SWC-107 | `reentrancy-external-call-before-state-write` | Reentrancy: external call before state update | high |
| SWC-115 | `tx-origin-authorization` | Authorization via tx.origin | high |
| SWC-104 | `unchecked-low-level-call` | Unchecked low-level call return value | medium |
| SWC-101 | `integer-overflow-pre-0.8` | Unchecked arithmetic on pragma below 0.8.0 | medium |
| SWC-106 | `unprotected-selfdestruct` | Unprotected selfdestruct | critical |
| SWC-116 | `block-timestamp-dependence` | Dependence on block.timestamp | medium |
| SWC-112 | `arbitrary-delegatecall` | Delegatecall to untrusted target | high |
| SWC-103 | `floating-pragma` | Floating (unlocked) pragma | low |
| SWC-110 | `assert-for-input-validation` | assert used for input validation | low |
| SWC-100 | `missing-function-visibility` | Function missing explicit visibility specifier | low |

Run `ghostchain rules` to print this list from the tool itself.

## Install

```bash
git clone https://github.com/joemunene-by/ghostchain.git
cd ghostchain
python -m venv .venv && source .venv/bin/activate
pip install -e .
```

Requires Python 3.11 or later.

## Quickstart

Scan a single file:

```bash
ghostchain scan path/to/Contract.sol
```

Scan a directory recursively:

```bash
ghostchain scan contracts/
```

Sample console output:

```
                      ghostchain findings
+----------+---------+-------------------------------------+-----------------------+
| Severity | SWC     | Rule                                | Location              |
+----------+---------+-------------------------------------+-----------------------+
| high     | SWC-107 | Reentrancy: external call before... | Vault.sol:13:9        |
+----------+---------+-------------------------------------+-----------------------+

Scanned 1 file(s), 1 finding(s). [high=1]
```

JSON output:

```bash
ghostchain scan contracts/ --format json --output report.json
```

SARIF output (for GitHub code scanning):

```bash
ghostchain scan contracts/ --format sarif --output ghostchain.sarif
```

### Flags

- `--format {console,json,sarif}` selects the output format (default `console`).
- `--min-severity LEVEL` reports only findings at or above `LEVEL`.
- `--fail-on LEVEL` makes the process exit non-zero when any finding is at or
  above `LEVEL` (default `high`). Use this to gate CI.
- `--output FILE` writes the report to a file instead of stdout.
- `--verbose` enables debug logging.

Severity levels, lowest to highest: `informational`, `low`, `medium`, `high`,
`critical`.

## GitHub code-scanning integration

ghostchain produces SARIF 2.1.0, which GitHub ingests natively. A minimal job:

```yaml
- name: Run ghostchain
  run: ghostchain scan contracts/ --format sarif --output ghostchain.sarif --fail-on critical
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ghostchain.sarif
```

Findings then appear in the repository Security tab under code scanning alerts.

## Limitations and false-positive disclaimer

ghostchain uses static heuristics over tokenized source. It does not build a
full control-flow or data-flow graph, does not resolve cross-contract calls, and
does not perform symbolic execution. It is a fast first-pass linter, not a
substitute for manual review, fuzzing, or formal verification. Expect both false
positives (flagged code that is actually safe) and false negatives (real bugs it
does not model). Treat every finding as a prompt to investigate, and tune
`--min-severity` and `--fail-on` to your risk tolerance.

## Roadmap

- Data-flow tracking to tie attacker-controlled inputs to delegatecall targets.
- Function-scoped reentrancy analysis across modifiers and inherited contracts.
- More detectors: unchecked ERC20 transfers, `gasleft()` misuse, weak access
  control on initializers, signature replay.
- Configurable rule sets and per-rule suppression via inline comments.
- Baseline mode to track only newly introduced findings.

## License

MIT. See [LICENSE](LICENSE).

---

<sub>Part of <a href="https://github.com/joemunene-by/ghostsuite">ghostsuite</a>: eleven open-source security tools, one ghost.</sub>
