"""Requests of ``approvals.yaml`` against the requirements of a run report (plan Z1.8.3e, D2,
D3).

A requirement matches a request with the same ``(address, action)``; every requirement needs
one, whatever its kind (D2). A requirement without a request is ``APPROVAL-MISSING-001``
(exit code 3) with a snippet to paste; a request without a requirement is a warning,
``APPROVAL-REQUEST-001``. The findings carry the address of the report (from the closed
grammar of approvals) and places in the file, never a reason, a comment or another value of
the file (W9).

The snippet has its own writer: every value in double quotes with ``"`` as the one escape
(the grammar of addresses has no backslash, the actions come from a list), an indent of 2,
LF, the order of the report and an empty reason the human fills in. It is read back through
the strict YAML reader before it is returned; a snippet that does not read back is a bug of
infra (``AssertionError`` without the address). No I/O.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from infra.domain.approval.requests import REQUESTS_FILE, ApprovalRequest, ApprovalRequests
from infra.domain.approval.resource import RequiredApproval
from infra.domain.human_file import Locate
from infra.domain.results import Finding, Location
from infra.domain.run.report import RunReport
from infra.domain.yaml_input import parse

SOURCE: Final = "approval"
APPROVAL_MISSING: Final = "APPROVAL-MISSING-001"
APPROVAL_REQUEST: Final = "APPROVAL-REQUEST-001"
_HEAD: Final = 'apiVersion: "infra/v0"\nkind: "ApprovalRequests"\nrequests:\n'
_MISSING: Final = (
    f"This change of the run's plan has no request in {REQUESTS_FILE} of the stage. Paste the "
    "snippet from the output under the key requests: with an indent of 2 (remove an empty "
    "list []), write the reason and run the command again."
)
_UNUSED: Final = (
    "This request matches no change of the run's plan. Remove it if the change is no longer "
    "planned."
)


@dataclass(frozen=True)
class RequestMatch:
    missing: tuple[RequiredApproval, ...]  # in the order of the report
    unused: tuple[ApprovalRequest, ...]  # in the order of the file


def match_requests(report: RunReport, requests: ApprovalRequests | None) -> RequestMatch:
    """The requirements of ``report`` without a request and the requests without a
    requirement; ``requests`` is None when the stage has no file."""
    listed = () if requests is None else requests.requests
    asked = {(request.address, request.action) for request in listed}
    needed = {(item.address, item.action) for item in report.requirements}
    return RequestMatch(
        missing=tuple(i for i in report.requirements if (i.address, i.action) not in asked),
        unused=tuple(r for r in listed if (r.address, r.action) not in needed),
    )


def missing_findings(match: RequestMatch, locate: Locate | None, shown: str) -> tuple[Finding, ...]:
    """One ``APPROVAL-MISSING-001`` per missing requirement and one ``APPROVAL-REQUEST-001`` per
    unused request. ``locate`` is that of the parsed file (None without a file); a warning
    points at the key ``requests`` of the file and carries the request's address."""
    found = [
        Finding(
            source=SOURCE,
            severity="approval_required",
            code=APPROVAL_MISSING,
            message=_MISSING,
            location=Location(path=shown, address=item.address),
        )
        for item in match.missing
    ]
    for request in match.unused:
        place = Location(path=shown) if locate is None else locate(("requests",))
        found.append(
            Finding(
                source=SOURCE,
                severity="warning",
                code=APPROVAL_REQUEST,
                message=_UNUSED,
                location=Location.model_validate(place.model_dump() | {"address": request.address}),
            )
        )
    return tuple(found)


def _quoted(value: str) -> str:
    return '"' + value.replace('"', '\\"') + '"'


def request_snippet(missing: Sequence[RequiredApproval], *, whole_file: bool) -> str:
    """The requests of ``missing`` to paste: the whole ``approvals.yaml`` when the stage has no
    file, otherwise the items alone for the list under ``requests:``."""
    items = "".join(
        f"  - address: {_quoted(item.address)}\n"
        f"    action: {_quoted(item.action)}\n"
        '    reason: ""\n'
        for item in missing
    )
    parsed = parse(_HEAD + items, REQUESTS_FILE)
    expected = [{"address": i.address, "action": i.action, "reason": ""} for i in missing]
    data = parsed.data if isinstance(parsed.data, dict) else {}
    if parsed.findings or (data.get("requests") or []) != expected:
        msg = "the snippet of approvals.yaml does not read back as its requests"
        raise AssertionError(msg)
    return _HEAD + items if whole_file else items
