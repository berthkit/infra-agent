"""The grammars of a readiness report: what each value takes and refuses (plan Z2.7b.2a)."""

import datetime as dt
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from infra.domain.readiness import values as v

ACCEPTED: dict[str, list[object]] = {
    "Text": ["Zażółć gęślą jaźń", "日本語 <b>&", "a" * 1000, "e" + "\u0301" * 4],
    "Id": ["a", "0-a", "a" * 63],
    "Amount": ["0", "100.00", "123456789012.1234"],
    "Count": [1, 1_000_000],
    "Day": [dt.date(2026, 11, 2)],
    "Provider": ["provider-b", "A 1.0", "a" * 40],
    "EvidenceRef": ["test-1", "section:exitPlan"],
    "AccountLabel": ["account-1"],
}
# A text with a control, invisible or direction character, too long, or with too many marks.
TEXTS = ["", " \u00a0", "a\nb", "a\tb", "a\u202eb", "a\u2028b", "a\u200bb", "a\U000e0001b", 1]
TEXTS += [" ", "a\u00a0b", "a\u2003b", "a\ue000", "a\uffff"]
TEXTS += ["\u3164", "\u2800", "\u115f", "\u1160", "\uffa0", "\U0001d159"]
AMOUNTS = "NaN Infinity -5 +5 1e999999 1_000 .5 1. 1.12345 1234567890123 \u0661\u0662 \uff11"
REFUSED: dict[str, list[object]] = {
    "Text": [*TEXTS, "a" * 1001, "e" + "\u0301" * 5, "e" + "\u20dd" * 5],
    "Id": ["", "-a", "A", "a_b", "a.b", "a" * 64, "a\n", "ą"],
    "Amount": [*AMOUNTS.split(), "", " 1", "1 ", "1\n", 1, 1.5],
    "Count": [0, -1, 1_000_001, True, "1", 1.0],
    "Gigabytes": [-1, 10**10],
    "Objects": [-1, 10**16],
    "Days": [0, 36_501],
    "Seq": [0, 1001],
    "Day": [dt.datetime(2026, 11, 2, 12, 30), "2026-11-02", 20261102],
    "Provider": ["", " a", "a ", "a" * 41, "<b>", "ą"],
    "EvidenceRef": ["section:other", "exitPlan"],
    "AccountLabel": ["account-1..2", "123456789012", "account-123456789012", "a12345678-1"],
}
# One ref a line, COMMIT stands for a commit of 12 hex digits.
REFS = """https://example.com
https://a-b.example.com/x/y_z(1).html#part
scaleway/docs-content@COMMIT:pages/a-b/faq.mdx
hashicorp/terraform-provider-aws@v6.74.0:docs
boto/botocore@1.43:a/b.json
customer:Bill 2026-10_v1.pdf"""
NOT_REFS = r"""https://docs.aws.amazon.com@example.org/x
https://user:x@example.com/
https://example.com:443/
https://example.com/?q=1
https://example.com/a@b
https://192.0.2.1/x
https://[2001:db8::1]/x
https://2130706433/
https://localhost/
https://xn--bcher-kva.example.com/
https://example.xn--p1ai/
https://ex%s.com/
https://example.com\x
https://example.com/a b
https://example.com/"><b>
https://-a.example.com/
http://example.com/
HTTPS://example.com/
https://EXAMPLE.com/
//example.com
javascript:alert(1)
data:text/html,x
file:///etc/passwd
example/docs-content@COMMIT:a.mdx
scaleway/other@COMMIT:a.mdx
scaleway/docs-content@main:a.mdx
scaleway/docs-content@HEAD:a.mdx
scaleway/docs-content@0123456789a:a.mdx
scaleway/docs-content@v1:a.mdx
scaleway/docs-content@v1.2.3.4:a.mdx
scaleway/docs-content@COMMIT:a/../b
scaleway/docs-content@COMMIT:/a
scaleway/docs-content@COMMIT:a b
scaleway/docs-content@COMMIT:<b>
scaleway/docs-content@COMMIT:
customer:
customer: a
customer:a/b
customer:a@example.com
customer:<b>
a plain text""".replace("%s", "\u0430mple")  # a Cyrillic letter


def refs(text: str) -> list[object]:
    return [line.replace("COMMIT", "0123456789ab") for line in text.splitlines()]


ACCEPTED["Ref"] = [*refs(REFS), "https://example.com/" + "a" * 280, "customer:" + "a" * 120]
REFUSED["Ref"] = [
    *(*refs(NOT_REFS), "customer:a ", "customer:" + "a" * 121),
    *("https://example.com/" + "a" * 281, "https://example.com/\n"),
]


@pytest.mark.parametrize("name", sorted(ACCEPTED))
def test_accepted(name: str) -> None:
    kind: Any = TypeAdapter(getattr(v, name))
    assert [kind.validate_python(x, strict=True) for x in ACCEPTED[name]] == ACCEPTED[name]


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_refused(name: str) -> None:
    kind: Any = TypeAdapter(getattr(v, name))
    for value in REFUSED[name]:
        with pytest.raises(ValidationError):
            pytest.fail(f"accepted: {kind.validate_python(value, strict=True)!r}")


FITS = [("bucket-3", 1), ("service-1..3", 3), ("load-balancer-2..3", 2)]
MISFITS = [("bucket-3", 2), ("bucket-3..3", 1), ("service-1..3", 2), ("service-3..1", 3)]
MISFITS += [("bucket-0", 1), ("Bucket-1", 1), ("bucket", 1), ("<img src=x>-1", 1)]
MISFITS += [("a123456789012-1", 1), ("a12345678-1..2", 2)]


def test_a_label_fits_its_count() -> None:
    assert [pair for pair in FITS if v.label_problem(*pair) is not None] == []
    assert [pair for pair in MISFITS if v.label_problem(*pair) is None] == []
