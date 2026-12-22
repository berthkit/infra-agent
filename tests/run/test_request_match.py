"""Requests against the requirements of a run report, and the snippet (plan Z1.8.3e, D2, D3,
A6, W4, W9)."""

import pytest

from infra.domain.approval.requests import REQUESTS, ApprovalRequests, check_requests
from infra.domain.approval.resource import MAX_ADDRESS
from infra.domain.human_file import locator
from infra.domain.run.request_match import (
    APPROVAL_MISSING,
    APPROVAL_REQUEST,
    RequestMatch,
    match_requests,
    missing_findings,
    request_snippet,
)
from run_reports import BUCKET, DB, need, report

SHOWN = "projects/web/envs/prod/stages/data/approvals.yaml"

HEAD = 'apiVersion: "infra/v0"\nkind: "ApprovalRequests"\n'
REASON = '    reason: "Rmarker"\n'


def _requests(*pairs: tuple[str, str]) -> tuple[ApprovalRequests, str]:
    body = "".join(
        f'  - address: "{a}"\n    action: "{b}"\n' + REASON + "    # Cmarker\n" for a, b in pairs
    )
    text = HEAD + ("requests:\n" + body if pairs else "requests: []\n")
    model, findings, _ = check_requests(text, SHOWN)
    assert findings == [] and model is not None
    return model, text


def test_missing_unused_and_both() -> None:
    reported = report()  # requirements: DB forget, then BUCKET forget (sorted)
    first, second = reported.requirements
    assert match_requests(reported, None) == RequestMatch(missing=(first, second), unused=())
    model, _ = _requests((BUCKET, "forget"), (DB, "forget"))
    assert match_requests(reported, model) == RequestMatch(missing=(), unused=())
    model, _ = _requests((BUCKET, "forget"), ("aws_s3_bucket.old", "delete"))
    assert match_requests(reported, model) == RequestMatch(
        missing=(first,), unused=(model.requests[1],)
    )


def test_another_action_of_the_same_address_is_missing() -> None:
    model, _ = _requests((BUCKET, "delete"), (DB, "forget"))
    match = match_requests(report(), model)
    assert [(r.address, r.action) for r in match.missing] == [(BUCKET, "forget")]
    assert match.unused == (model.requests[0],)


def test_the_findings_of_missing_and_unused() -> None:
    model, text = _requests((BUCKET, "forget"), ("aws_s3_bucket.old", "delete"))
    parsed = check_requests(text, SHOWN)[2]
    assert parsed is not None
    found = missing_findings(match_requests(report(), model), locator(parsed, REQUESTS), SHOWN)
    missing = [f for f in found if f.code == APPROVAL_MISSING]
    unused = [f for f in found if f.code == APPROVAL_REQUEST]
    assert [(f.severity, f.location and f.location.address) for f in missing] == [
        ("approval_required", DB)
    ]
    assert "requests:" in missing[0].message and "[]" in missing[0].message
    assert [(f.severity, f.location and f.location.address) for f in unused] == [
        ("warning", "aws_s3_bucket.old")
    ]
    place = unused[0].location
    assert place is not None and (place.path, place.field) == (SHOWN, "requests")
    assert place.line is not None and place.column is not None
    assert "marker" not in repr(found)  # W9: no reason, no comment


def test_without_a_file_the_missing_have_the_path_only() -> None:
    found = missing_findings(match_requests(report(), None), None, SHOWN)
    assert [(f.location and (f.location.path, f.location.line)) for f in found] == [
        (SHOWN, None),
        (SHOWN, None),
    ]


def _paste(snippet: str, *, reason: str = "Moved to the archive.", into: str = "") -> str:
    filled = snippet.replace('reason: ""', f'reason: "{reason}"')
    return into + filled if into else filled


LONG = "module.a.aws_s3_bucket.b" + '["k"]'
LONGEST = "module.m[0]." + "aws_s3_bucket.x" + "y" * (MAX_ADDRESS - 32) + '["k"]'


def test_the_whole_file_reads_back_and_is_deterministic() -> None:
    needs = report(requirements=[need(BUCKET), need(LONG), need(LONGEST)]).requirements
    assert len(LONGEST) == MAX_ADDRESS
    snippet = request_snippet(needs, whole_file=True)
    assert snippet == request_snippet(needs, whole_file=True)
    assert "\r" not in snippet and snippet.isascii() and snippet.endswith("\n")
    model, findings, _ = check_requests(_paste(snippet), SHOWN)
    assert findings == [] and model is not None
    assert [(r.address, r.action) for r in model.requests] == [(n.address, n.action) for n in needs]
    _, findings, _ = check_requests(snippet, SHOWN)
    assert [f.code for f in findings] == ["INPUT-SCHEMA-001"] * 3  # the empty reasons


@pytest.mark.parametrize("listed", ["requests:\n", "requests: []\n"])
def test_the_items_go_under_requests(listed: str) -> None:
    """A6: the items alone, under ``requests:`` with an indent of 2 (``[]`` removed)."""
    _, text = _requests((DB, "forget"))
    if listed == "requests: []\n":
        text = HEAD + listed
    items = request_snippet([need(BUCKET)], whole_file=False)
    assert items.startswith("  - address: ")
    pasted = _paste(items, into=text.replace("requests: []\n", "requests:\n"))
    model, findings, _ = check_requests(pasted, SHOWN)
    assert findings == [] and model is not None
    assert model.requests[-1].address == BUCKET


def test_an_address_shaped_like_a_credential() -> None:
    """W4: the snippet is made; pasted, the file stops on the secret scan."""
    address = "aws_s3_bucket.cfk_backup_bucket_primary_region"
    snippet = request_snippet([need(address)], whole_file=True)
    _, findings, _ = check_requests(_paste(snippet), SHOWN)
    assert "APPROVAL-SECRET-002" in [f.code for f in findings]
