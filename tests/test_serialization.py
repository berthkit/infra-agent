"""Tests for JSON serialization (ADR-020)."""

import pytest

from infra.domain.serialization import dumps_json


def test_pretty_output_is_sorted_indented_and_ends_with_newline() -> None:
    assert dumps_json({"b": 1, "a": [1, 2]}) == '{\n  "a": [\n    1,\n    2\n  ],\n  "b": 1\n}\n'


def test_compact_output_is_one_line() -> None:
    assert dumps_json({"b": 1, "a": {"d": None, "c": True}}, compact=True) == (
        '{"a":{"c":true,"d":null},"b":1}\n'
    )


def test_non_ascii_is_not_escaped() -> None:
    assert dumps_json({"msg": "zażółć ✓"}, compact=True) == '{"msg":"zażółć ✓"}\n'


def test_no_carriage_returns_or_trailing_spaces() -> None:
    text = dumps_json({"a": {"b": [1, {"c": "x"}]}, "d": []})
    assert "\r" not in text
    assert all(line == line.rstrip(" ") for line in text.split("\n"))


@pytest.mark.parametrize("value", [float("inf"), float("-inf"), float("nan")], ids=str)
@pytest.mark.parametrize("compact", [False, True], ids=["pretty", "compact"])
def test_non_finite_numbers_are_rejected(value: float, compact: bool) -> None:
    # Infinity and NaN are not valid JSON (ADR-020).
    with pytest.raises(ValueError, match="not JSON compliant"):
        dumps_json({"x": value}, compact=compact)
