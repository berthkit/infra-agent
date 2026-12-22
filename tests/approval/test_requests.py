"""approvals.yaml of a stage: the model and the strict reading (plan Z1.8.3e, D1, W2, W3).

Secret-shaped values are built at run time, never written in a file (invariant 8).
"""

import pytest

from infra.domain.approval.requests import (
    MAX_REASON,
    REQUESTS,
    REQUESTS_FILE,
    ApprovalRequest,
    check_requests,
)
from infra.domain.results import Finding

SHOWN = "projects/web/envs/prod/stages/data/approvals.yaml"
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
BUCKET = "module.assets.aws_s3_bucket.this[0]"
HEAD = 'apiVersion: "infra/v0"\nkind: "ApprovalRequests"\n'


def _file(*items: tuple[str, str, str]) -> str:
    if not items:
        return HEAD + "requests: []\n"
    body = "".join(
        f'  - address: "{address}"\n    action: "{action}"\n    reason: {reason}\n'
        for address, action, reason in items
    )
    return HEAD + "requests:\n" + body


def _codes(findings: list[Finding]) -> list[str]:
    return [finding.code for finding in findings]


def _fails(text: str, code: str = "INPUT-SCHEMA-001") -> list[Finding]:
    model, findings, _ = check_requests(text, SHOWN)
    assert model is None or findings, text
    assert code in _codes(findings), findings
    return findings


def test_the_name_and_a_valid_file_with_a_comment() -> None:
    assert REQUESTS_FILE == "approvals.yaml"
    text = "# why the bucket goes\n" + _file((BUCKET, "forget", '"It moves to the archive."'))
    model, findings, _ = check_requests(text, SHOWN)
    assert findings == []
    assert model is not None
    assert model.requests == (
        ApprovalRequest(address=BUCKET, action="forget", reason="It moves to the archive."),
    )


def test_an_empty_list_and_the_longest_reason() -> None:
    model, findings, _ = check_requests(_file(), SHOWN)
    assert (findings, model is not None and model.requests) == ([], ())
    longest = '"' + "x" * MAX_REASON + '"'
    model, findings, _ = check_requests(_file((BUCKET, "delete", longest)), SHOWN)
    assert findings == [] and model is not None


@pytest.mark.parametrize(
    "text",
    [
        _file().replace("kind:", 'approver: "ann"\nkind:'),
        _file((BUCKET, "forget", '"ok"')) + '    approver: "ann"\n',
        _file().replace('"ApprovalRequests"', '"Approvals"'),
        _file().replace('"infra/v0"', '"infra/v1"'),
        HEAD,
    ],
)
def test_unknown_fields_another_kind_and_a_missing_list(text: str) -> None:
    _fails(text)


def test_two_requests_of_one_change_name_neither_value() -> None:
    reason = "Ymarker"
    text = _file((BUCKET, "forget", f'"{reason}"'), (BUCKET, "forget", '"again"'))
    found = _fails(text)
    assert BUCKET not in repr(found) and reason not in repr(found)
    other = _file((BUCKET, "forget", '"a"'), (BUCKET, "delete", '"b"'))
    model, findings, _ = check_requests(other, SHOWN)
    assert findings == [] and model is not None and len(model.requests) == 2


@pytest.mark.parametrize(
    "reason",
    [
        '"\\e[2J marker"',  # ESC: a terminal sequence
        '"\\u202E marker"',  # a right-to-left override
        '"\\0 marker"',  # NUL
        '"\\L marker"',  # U+2028, a line separator
        '"a\\r\\nb marker"',
        '"\\t marker"',
        '"   "',
        '""',
        '"' + "x" * (MAX_REASON + 1) + '"',
        "|\n      two\n      lines marker",
        "12",
    ],
)
def test_the_reason_is_one_line_of_plain_text(reason: str) -> None:
    found = _fails(_file((BUCKET, "forget", reason)))
    assert [f.location.field for f in found if f.location] == ["requests[0].reason"]
    assert "marker" not in repr(found) and "xxxx" not in repr(found)


@pytest.mark.parametrize(
    ("address", "action"),
    [
        ("data.aws_iam_policy.x", "forget"),
        ("aws_s3_bucket.Logs", "forget"),
        ("aws_s3_bucket." + "a" * 512, "forget"),
        (BUCKET, "destroy"),
        (BUCKET, "no-op"),
    ],
)
def test_the_address_and_the_action_of_the_grammar_of_approvals(address: str, action: str) -> None:
    found = _fails(_file((address, action, '"ok"')))
    assert all(f.location is None or f.location.path == SHOWN for f in found)


def test_a_key_named_like_a_credential() -> None:
    text = _file((BUCKET, "forget", '"ok"')) + '    token: "x"\n'
    found = _fails(text, REQUESTS.key_name_code)
    assert set(_codes(found)) == {"APPROVAL-SECRET-001", "INPUT-SCHEMA-001"}


@pytest.mark.parametrize(
    "text",
    [
        _file((BUCKET, "forget", f'"the key {AWS_KEY}"')),
        _file((BUCKET, "forget", '"ok"')).replace("requests:", f"requests:  # {AWS_KEY}"),
        _file((BUCKET, "forget", '"\\x41' + AWS_KEY[1:] + '"')),
    ],
)
def test_a_credential_in_a_reason_or_a_comment(text: str) -> None:
    found = _fails(text, "APPROVAL-SECRET-002")
    assert {f.source for f in found if f.code.startswith("APPROVAL-")} == {"approval"}
    assert AWS_KEY[4:] not in repr(found)


@pytest.mark.parametrize(
    ("old", "new"),
    [('kind: "ApprovalRequests"', 'kind: &k "ApprovalRequests"'), ("reason: ", "reason: !!str ")],
)
def test_anchors_and_tags(old: str, new: str) -> None:
    text = _file((BUCKET, "forget", '"ok"')).replace(old, new)
    model, findings, _ = check_requests(text, SHOWN)
    assert model is None and _codes(findings) == ["INPUT-YAML-002"]
