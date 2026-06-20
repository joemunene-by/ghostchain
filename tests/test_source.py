from __future__ import annotations

from ghostchain.source import SourceFile, strip_comments_and_strings


def test_strip_preserves_length_and_newlines():
    text = 'a // comment\nb /* block */ c\nd "string" e\n'
    cleaned = strip_comments_and_strings(text)
    assert len(cleaned) == len(text)
    assert cleaned.count("\n") == text.count("\n")


def test_strip_blanks_comment_content():
    cleaned = strip_comments_and_strings("x // selfdestruct(a)\n")
    assert "selfdestruct" not in cleaned
    assert cleaned.startswith("x ")


def test_strip_blanks_string_content():
    cleaned = strip_comments_and_strings('y = "tx.origin == owner";\n')
    assert "tx.origin" not in cleaned
    assert "y =" in cleaned


def test_quote_inside_comment_not_a_string():
    text = "// it's fine\nreal code;\n"
    cleaned = strip_comments_and_strings(text)
    assert "real code;" in cleaned


def test_line_and_column_mapping():
    src = SourceFile.from_text("f.sol", "line1\nline2 token\nline3\n")
    offset = src.raw.index("token")
    assert src.line_of(offset) == 2
    assert src.column_of(offset) == src.raw.index("token") - src.raw.index("\n")


def test_pragma_versions():
    src = SourceFile.from_text("f.sol", "pragma solidity ^0.7.6;\n")
    assert src.pragma_versions() == ["0.7.6"]
