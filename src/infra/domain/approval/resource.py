"""Required approvals of changes of a plan: one address and one action (ADR-043, point 2;
plan Z1.8.3b, D2-D4).

A change that a policy rule (exit code 3) lets pass only with a human's approval becomes a
``RequiredApproval``: the literal ``resource_changes[].address`` of ``plan.json`` and one
action of a closed list. Both go into an approval document and so into an entry of the
immutable decision log, which holds no free text: an address outside the closed ASCII
grammar (``APPROVAL-ADDRESS-001``), a list of actions outside the table and a change of a
deposed object (``APPROVAL-ACTION-001``) have no way of approval (exit code 2). The grammar
and the table may be revised without a migration until the test of Z1.8.8 on the output of
the locked ``tofu`` (U9).

The list of requirements is sorted by ``(kind, address, action)`` without repetitions; two
rules about the same pair merge their codes. This package never imports
``infra.domain.log`` (plan Z1.8.3a, condition 1).
"""

import re
from collections.abc import Iterable, Sequence
from typing import Annotated, Final, Literal, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, model_validator

from infra.domain.digests import PolicyCode
from infra.domain.results import Finding, Location, sanitize_text

APPROVAL_ADDRESS: Final = "APPROVAL-ADDRESS-001"
APPROVAL_ACTION: Final = "APPROVAL-ACTION-001"
SOURCE: Final = "approval"
# The longest address an approval takes. The renderer gives module labels from component
# identifiers (at most 20 characters) and modules of infra-modules nest at most one level, so
# a real address stays under 250 characters; an entry with an address of this length is far
# below MAX_ENTRY_BYTES of the log (docs/formats/approval.md, "Resource address").
MAX_ADDRESS: Final = 512

_NAME = r"[a-z_][a-z0-9_-]*"
# A number of count without a sign or a leading zero (at most 9 digits), or a key of
# for_each of lowercase letters, digits, "_" and "-".
_INDEX = r'(?:\[(?:0|[1-9][0-9]{0,8})\]|\["[a-z0-9_-]+"\])'
ADDRESS: Final = re.compile(
    rf"(?:module\.{_NAME}{_INDEX}?\.)*(?!(?:module|data)\.){_NAME}\.{_NAME}{_INDEX}?"
)

ResourceAction = Literal["create", "update", "delete", "delete-create", "create-delete", "forget"]
# The whole list change.actions of plan.json, in its order (D3); no other list is an action.
_ACTIONS: Final[dict[tuple[str, ...], ResourceAction]] = {
    ("create",): "create",
    ("update",): "update",
    ("delete",): "delete",
    ("delete", "create"): "delete-create",
    ("create", "delete"): "create-delete",
    ("forget",): "forget",
}
# The values of change.actions that a message may name; any other value is "other" (W6).
_KNOWN: Final = frozenset({"create", "update", "delete", "forget", "no-op", "read"})
# A message names at most this many actions, then their number only (S-2).
_SHOWN_ACTIONS: Final = 5


def is_address(value: object) -> bool:
    """Whether ``value`` is an address an approval can carry (D2): a full match, ASCII."""
    return type(value) is str and len(value) <= MAX_ADDRESS and bool(ADDRESS.fullmatch(value))


def _check_address(value: str) -> str:
    if not is_address(value):
        msg = f"must be a resource address of the grammar of approvals, at most {MAX_ADDRESS}"
        raise ValueError(msg + " characters")
    return value


ResourceAddress = Annotated[str, AfterValidator(_check_address)]


def _listed(actions: object) -> tuple[object, ...] | None:
    """The items of a JSON list (``list`` or ``tuple``); None for any other value of
    ``plan.json``: a text, an object, a set, ``null``, a number (S-2)."""
    if type(actions) is list or type(actions) is tuple:
        return tuple(actions)
    return None


def action_of(actions: Sequence[object]) -> ResourceAction | None:
    """The action of a whole list ``change.actions``; None for any value outside D3."""
    items = _listed(actions)
    if items is None or not all(type(item) is str for item in items):
        return None
    return _ACTIONS.get(tuple(str(item) for item in items))


class RequiredApproval(BaseModel):
    """A change of the plan that needs an approval document of kind ``resource-action``."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    kind: Literal["resource-action"]
    address: ResourceAddress
    action: ResourceAction
    policy_codes: tuple[PolicyCode, ...]

    @model_validator(mode="after")
    def _codes(self) -> Self:
        if not self.policy_codes or list(self.policy_codes) != sorted(set(self.policy_codes)):
            msg = "policy_codes must be sorted, without repetitions and not empty"
            raise ValueError(msg)
        return self

    def key(self) -> tuple[str, str, str]:
        return (self.kind, self.address, self.action)


def requirements_of(items: Iterable[RequiredApproval]) -> tuple[RequiredApproval, ...]:
    """The list of requirements: sorted by ``(kind, address, action)``, codes merged."""
    merged: dict[tuple[str, str, str], RequiredApproval] = {}
    for item in items:
        known = merged.get(item.key())
        if known is not None:
            codes = tuple(sorted({*known.policy_codes, *item.policy_codes}))
            item = known.model_copy(update={"policy_codes": codes})
        merged[item.key()] = item
    return tuple(merged[key] for key in sorted(merged))


def _shown(address: str) -> str:
    """The address for a message: cut to the limit first, then escaped to printable ASCII,
    so a hostile value never reaches a terminal or --json raw (W6)."""
    cut = sanitize_text(address[:MAX_ADDRESS]).encode("ascii", "backslashreplace")
    return cut.decode("ascii") or "(empty address)"


def _blocked(code: str, address: str, message: str) -> Finding:
    return Finding(
        source=SOURCE,
        severity="blocked",
        code=code,
        message=message,
        location=Location(address=_shown(address)),
    )


def _actions_shown(actions: Sequence[object]) -> str:
    """At most ``_SHOWN_ACTIONS`` names, each a known action or "other", and the number."""
    items = _listed(actions)
    if items is None:
        return "a value instead of a list of actions"
    first = items[:_SHOWN_ACTIONS]
    names = [item if type(item) is str and item in _KNOWN else "other" for item in first]
    more = ", ..." if len(items) > len(first) else ""
    return f"{len(items)} actions: {', '.join(names) or 'none'}{more}"


def required_from_change(
    address: str, actions: Sequence[object], code: str, *, deposed: str | None
) -> RequiredApproval | Finding:
    """The requirement of one change of ``plan.json`` that rule ``code`` lets pass only with
    an approval, or a block (exit code 2) when infra cannot approve it (D4)."""
    if not is_address(address):
        return _blocked(
            APPROVAL_ADDRESS,
            str(address),
            "infra can approve only addresses made of lowercase letters, digits, '_' and '-', "
            f"up to {MAX_ADDRESS} characters; change the key of this resource (for_each, count) "
            "or the change itself",
        )
    if deposed is not None:
        return _blocked(
            APPROVAL_ACTION,
            address,
            "infra cannot approve a change of a deposed object: one approval would cover two "
            "objects under one address; finish or undo the earlier replacement first",
        )
    action = action_of(actions)
    if action is None:
        return _blocked(
            APPROVAL_ACTION,
            address,
            f"infra cannot approve this kind of change ({_actions_shown(actions)}); split it "
            "into changes infra knows, or report the plan as a bug",
        )
    return RequiredApproval(
        kind="resource-action", address=address, action=action, policy_codes=(code,)
    )
