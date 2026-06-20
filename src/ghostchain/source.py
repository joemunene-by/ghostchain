"""Solidity source preprocessing.

Provides a comment- and string-aware cleaner that replaces the contents of
comments and string/hex literals with spaces while preserving newlines and the
overall character offsets. Preserving offsets means line and column numbers
computed against the cleaned text map back exactly onto the original source,
which keeps reported locations accurate while removing the most common source
of false positives (patterns that appear inside comments or string literals).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SourceFile:
    """A loaded Solidity source file plus its cleaned counterpart.

    ``raw`` is the original text (used for human-readable code snippets).
    ``cleaned`` has every comment and string/hex literal blanked to spaces, with
    newlines and length preserved so that any offset in ``cleaned`` refers to the
    identical offset in ``raw``.
    """

    path: str
    raw: str
    cleaned: str

    @classmethod
    def load(cls, path: str) -> SourceFile:
        with open(path, encoding="utf-8", errors="replace") as handle:
            raw = handle.read()
        return cls(path=path, raw=raw, cleaned=strip_comments_and_strings(raw))

    @classmethod
    def from_text(cls, path: str, raw: str) -> SourceFile:
        return cls(path=path, raw=raw, cleaned=strip_comments_and_strings(raw))

    def line_of(self, offset: int) -> int:
        """Return the 1-based line number for a character ``offset``."""
        return self.raw.count("\n", 0, offset) + 1

    def column_of(self, offset: int) -> int:
        """Return the 1-based column number for a character ``offset``."""
        last_newline = self.raw.rfind("\n", 0, offset)
        return offset - last_newline

    def snippet(self, line: int) -> str:
        """Return the original source text of a 1-based ``line``, trimmed."""
        lines = self.raw.splitlines()
        if 1 <= line <= len(lines):
            return lines[line - 1].strip()
        return ""

    def pragma_versions(self) -> list[str]:
        """Cheap helper: all version tokens following a ``pragma solidity``."""
        import re

        versions: list[str] = []
        for match in re.finditer(r"pragma\s+solidity([^;]*);", self.cleaned):
            versions.extend(re.findall(r"\d+\.\d+\.\d+", match.group(1)))
        return versions


def strip_comments_and_strings(text: str) -> str:
    """Blank out comments and string/hex literals, preserving offsets.

    The scanner is a small hand-written state machine so that delimiters inside
    comments or strings do not confuse each other (for example a ``//`` inside a
    string, or a quote inside a comment). Every removed character is replaced by
    a space, except newlines which are kept so line numbers stay stable.
    """
    out = list(text)
    i = 0
    n = len(text)

    NORMAL, LINE_COMMENT, BLOCK_COMMENT, STRING = range(4)
    state = NORMAL
    quote = ""

    def blank(index: int) -> None:
        if out[index] != "\n":
            out[index] = " "

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if state == NORMAL:
            if ch == "/" and nxt == "/":
                state = LINE_COMMENT
                blank(i)
                blank(i + 1)
                i += 2
                continue
            if ch == "/" and nxt == "*":
                state = BLOCK_COMMENT
                blank(i)
                blank(i + 1)
                i += 2
                continue
            if ch in ('"', "'"):
                state = STRING
                quote = ch
                blank(i)
                i += 1
                continue
            i += 1
            continue

        if state == LINE_COMMENT:
            if ch == "\n":
                state = NORMAL
            else:
                blank(i)
            i += 1
            continue

        if state == BLOCK_COMMENT:
            if ch == "*" and nxt == "/":
                blank(i)
                blank(i + 1)
                i += 2
                state = NORMAL
                continue
            blank(i)
            i += 1
            continue

        if state == STRING:
            if ch == "\\" and i + 1 < n:
                blank(i)
                blank(i + 1)
                i += 2
                continue
            if ch == quote:
                blank(i)
                i += 1
                state = NORMAL
                continue
            blank(i)
            i += 1
            continue

    return "".join(out)
