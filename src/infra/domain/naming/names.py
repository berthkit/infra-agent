"""Names of resources (ADR-021; plan Z1.3.6, D2-D4, D9).

The logical name of a component is ``{client}-{project}-{environment}-{component}``, and
``{client}-{project}-project-{component}`` on the level of the project (ADR-021 r4). Every
kind of name of one component (``base``, ``bucket``, ``database``, ``role``; the catalogue
says which a type has) comes from that one logical name, by the rules of the kind in the
catalogue of the platform (D2):

- a name that fits stays whole, without a hash;
- a longer one is shortened (D3): the hash is the first ``HASH_LENGTH`` hex characters of
  the SHA-256 of the logical name in UTF-8 (DC3); the members lose one character at a time
  from their end, always the longest, the earlier member of the scheme on a tie, until the
  members, three ``-`` and ``-<hash>`` fit; then each member drops a ``-`` at its end. Each
  member keeps at least one character, and identifiers start with a letter, so a name
  never has ``--``, never ends with ``-`` and starts with a letter;
- a bucket of a platform with the account-regional namespace (S3) ends with
  ``-<account>-<region>-an`` and counts it within its limit (D4); a region without that
  namespace, or with an unknown support, gives a problem, never a global name;
- a bucket of a platform with the suffix of the project (Scaleway, plan Z1.3.4c, D1, D2)
  ends with ``-`` and the first ``PROJECT_SUFFIX_LENGTH`` characters of the project's UUID
  and counts them within its limit. The suffix assumes random project identifiers (UUID
  v4): two projects with the same start of the UUID are one place for these names.

A frozen name wins (D9): a resource that exists keeps its name, whatever the rules of today.
Problems of the client's data come back as ``NameProblem`` (the rules of spec.yaml turn them
into findings); a frozen name of ``names.lock.yaml`` that does not fit its kind or place
comes back as ``LockProblem`` (plan Z1.3.6b, D6; a blocking finding, ``NAMES-LOCK-001``);
``ValueError`` is a bug of the caller. Messages hold fixed text and the catalogue's data
only, never an identifier, an account, a region or a name (invariants 8 and 9).

Changing this algorithm after the first apply changes the names of existing resources:
only with ``names.lock.yaml`` (``infra.domain.naming.lock``), which freezes them (ADR-021).
"""

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal, overload

from infra.domain.catalog.models import (
    NAME_KINDS,
    BucketNamespace,
    Catalog,
    NameKind,
    NameKindRules,
    Naming,
)
from infra.domain.tenancy.ids import PROJECT_LEVEL, UUID_PATTERN, env_problem, id_problem

__all__ = [
    "HASH_LENGTH",
    "LOCK_PLACE",
    "MIN_LOGICAL",
    "NAME_KINDS",
    "PROJECT_LEVEL",
    "PROJECT_SUFFIX_LENGTH",
    "RESTORE_LOCK",
    "FrozenName",
    "LockProblem",
    "LogicalName",
    "NameKind",
    "NameProblem",
    "Namespace",
    "Placement",
    "ResourceName",
    "component_names",
    "frozen_form",
    "logical_limits",
    "name_hash",
    "name_scope",
    "resource_name",
    "shorten",
]

Namespace = Literal["account-regional", "global"]
HASH_LENGTH: Final = 6
_MEMBERS: Final = 4
# The shortest logical part a shortened name needs: one character of each member, the three
# '-' between them and '-<hash>' (D3). A catalogue that leaves less does not load (D10).
MIN_LOGICAL: Final = _MEMBERS + (_MEMBERS - 1) + 1 + HASH_LENGTH
# The suffix of the account-regional namespace (research F5): -<account>-<region>-an, with
# the 12 digits of an AWS account.
_ACCOUNT_LENGTH: Final = 12
_ACCOUNT = re.compile(rf"[0-9]{{{_ACCOUNT_LENGTH}}}")
_REGIONAL_TAIL: Final = "-an"
# How the aws provider tells an account-regional bucket from a global one, for any account
# and any region, at apply and on reading (research F3, F4; terraform-provider-aws v6.74.0,
# internal/service/s3/bucket.go:59-61, internal/types/aws_account_id.go and aws_region.go,
# read 2026-11-26). A global name of this form is refused at apply.
_ACCOUNT_REGIONAL = re.compile(r"[a-z0-9.-]+-[0-9]{12}-[a-z]{2,4}(?:-[a-z]+)+-[0-9]{1,2}-an")
# The suffix of the project (plan Z1.3.4c, D1): '-' and the start of the project's UUID.
PROJECT_SUFFIX_LENGTH: Final = 8
_ANY_PROJECT: Final = "00000000-0000-4000-8000-000000000000"
_SEE: Final = " See docs/catalog.md."

# The code of a frozen name that does not fit its kind or place (plan Z1.3.6b, D4).
LOCK_PLACE: Final = "NAMES-LOCK-001"
# What a frozen name may look like (D9): a bucket of old may have '.', the other kinds are
# what infra builds.
_FROZEN = {
    "bucket": re.compile(r"[a-z0-9][a-z0-9.-]*[a-z0-9]"),
    "other": re.compile(r"[a-z][a-z0-9-]*[a-z0-9]"),
}


@dataclass(frozen=True)
class LogicalName:
    """The members of a name; ``environment`` is ``PROJECT_LEVEL`` on the project level.

    ``ValueError`` for a member that is not an identifier, for the reserved environment as
    an environment and, on the project level, for a component with ``-``: otherwise the
    environment ``project-x`` with the component ``y`` would equal the project's ``x-y``.
    """

    client: str
    project: str
    environment: str
    component: str

    def __post_init__(self) -> None:
        if any(id_problem(value) for value in (self.client, self.project, self.component)):
            msg = "the client, project and component must be identifiers"
            raise ValueError(msg)
        if self.environment == PROJECT_LEVEL:
            if "-" in self.component:
                msg = "a component of the project level has no '-'"
                raise ValueError(msg)
        elif env_problem(self.environment) is not None:
            msg = "the environment must be an identifier of an environment"
            raise ValueError(msg)

    @property
    def members(self) -> tuple[str, str, str, str]:
        return (self.client, self.project, self.environment, self.component)

    def text(self) -> str:
        return "-".join(self.members)


@dataclass(frozen=True)
class Placement:
    """Where the resource lies: the platform (``spec.cloud``), the account and the region."""

    platform: str
    account: str
    region: str


@dataclass(frozen=True)
class FrozenName:
    """A name already given to a resource (``names.lock.yaml``; ``frozen_names`` of
    ``infra.domain.naming.lock`` gives them)."""

    kind: NameKind
    name: str
    namespace: Namespace | None


@dataclass(frozen=True)
class ResourceName:
    """A name and the scope within which it must be unique (D5)."""

    kind: NameKind
    name: str
    shortened: bool
    namespace: Namespace | None
    scope: tuple[str, ...]


@dataclass(frozen=True)
class NameProblem:
    """Why the name cannot be made: a message and where in spec.yaml it belongs (the cloud,
    the region or the component's name). The rules of spec.yaml give it the code
    SPEC-NAME-002."""

    message: str
    where: Literal["cloud", "region", "name"]


@dataclass(frozen=True)
class LockProblem:
    """Why a frozen name of ``names.lock.yaml`` cannot be used (plan Z1.3.6b, D4, D6): the
    code ``NAMES-LOCK-00x`` and a message of fixed text, never a value of the file. A
    blocking finding: the fix is to restore a file, not to edit the lock."""

    code: str
    message: str


def name_hash(logical: LogicalName) -> str:
    """The first ``HASH_LENGTH`` hex characters of SHA-256 of the logical name (DC3)."""
    return hashlib.sha256(logical.text().encode("utf-8")).hexdigest()[:HASH_LENGTH]


def _cut(lengths: tuple[int, ...], budget: int) -> list[int]:
    """The lengths after cutting one character at a time from the longest member, the
    earlier one on a tie, until their sum is ``budget`` (D3), in closed form: every member
    longer than the level ``level`` ends at it, and the last ``spare`` of them one above."""
    level = max(lengths)
    while sum(min(length, level) for length in lengths) > budget:
        level -= 1
    capped = [index for index, length in enumerate(lengths) if length > level]
    spare = budget - sum(min(length, level) for length in lengths)
    keep = set(capped[len(capped) - spare :]) if spare else set()
    return [
        level + 1 if index in keep else min(length, level) for index, length in enumerate(lengths)
    ]


def shorten(logical: LogicalName, limit: int) -> tuple[str, bool]:
    """The logical part within ``limit`` characters and whether it was shortened (D3)."""
    if limit < MIN_LOGICAL:
        msg = f"a logical part needs at least {MIN_LOGICAL} characters"
        raise ValueError(msg)
    whole = logical.text()
    if len(whole) <= limit:
        return whole, False
    members = logical.members
    budget = limit - (_MEMBERS - 1) - 1 - HASH_LENGTH
    lengths = _cut(tuple(len(member) for member in members), budget)
    cut = [member[:length].rstrip("-") for member, length in zip(members, lengths, strict=True)]
    return "-".join((*cut, name_hash(logical))), True


def _regional_tail(account: str, region: str) -> str:
    """``-<account>-<region>-an``; ``ValueError`` for an account that is not 12 digits: the
    caller takes it from project.yaml, whose model checks it (review r1, remark 4)."""
    if not _ACCOUNT.fullmatch(account):
        msg = "the account of an account-regional bucket must be 12 digits"
        raise ValueError(msg)
    return f"-{account}-{region}{_REGIONAL_TAIL}"


def _project_tail(project: str) -> str:
    """``-`` and the first ``PROJECT_SUFFIX_LENGTH`` characters of the project (plan
    Z1.3.4c, D1); ``ValueError`` for a project that is not a lowercase UUID: the caller takes
    it from project.yaml, whose model checks it."""
    if not UUID_PATTERN.fullmatch(project):
        msg = "the project of a bucket with the suffix of the project must be a lowercase UUID"
        raise ValueError(msg)
    return "-" + project[:PROJECT_SUFFIX_LENGTH]


def logical_limits(naming: Naming) -> dict[NameKind, int]:
    """The room for the logical part of each kind, with the longest region of the namespace
    of buckets (D10) or the suffix of the project (plan Z1.3.4c, D1): ``catalog_problems``
    asks for at least ``MIN_LOGICAL``."""
    limits: dict[NameKind, int] = {}
    for kind, rules in naming.kinds.items():
        limit = rules.max_length
        space = naming.bucket_namespace
        if kind == "bucket" and space is not None:
            longest = max(len(region) for region in (*space.regions, *space.unsupported))
            limit -= len(_regional_tail("0" * _ACCOUNT_LENGTH, "x" * longest))
        elif kind == "bucket" and naming.bucket_suffix is not None:
            limit -= len(_project_tail(_ANY_PROJECT))
        limits[kind] = limit
    return limits


def _scope(rules: NameKindRules, kind: NameKind, placement: Placement) -> tuple[str, ...]:
    if rules.within == "platform":
        return (placement.platform, kind)
    if rules.within == "account":
        return (placement.platform, kind, placement.account)
    return (placement.platform, kind, placement.account, placement.region)


def name_scope(
    kind: NameKind, platform: str, account: str, region: str | None, catalog: Catalog
) -> tuple[str, ...] | None:
    """The scope of a name of ``kind`` (``ResourceName.scope``); without the region, the
    open scope of a kind whose scope has one (plan Z1.3.9c, D1), and None when the catalogue
    has no rules for the kind. ``ValueError`` for another platform than the catalogue's."""
    if platform != catalog.platform:
        msg = "the platform differs from the catalogue's"
        raise ValueError(msg)
    rules = catalog.naming.kinds.get(kind) if catalog.naming is not None else None
    if rules is None:
        return None
    scope = _scope(rules, kind, Placement(platform, account, region or ""))
    return scope[:3] if region is None and rules.within == "account-region" else scope


def _no_rules(platform: str) -> NameProblem:
    return NameProblem(
        f"The catalogue of {platform} has no rules for the names of resources in this version, "
        "so infra cannot name the resources of this stage (fail-closed). Use another platform "
        "for this stage; the gap is a bug of infra's catalogue." + _SEE,
        "cloud",
    )


def _region_problem(space: BucketNamespace, platform: str, region: str) -> NameProblem | None:
    if region in space.regions:
        return None
    if region in space.unsupported:
        message = (
            f"Buckets in this region of {platform} cannot take the account-regional namespace, "
            "the only namespace infra gives new buckets, so infra cannot name the bucket of "
            "this stage. Choose a region with that namespace; docs/catalog.md says which "
            "regions have it."
        )
    else:
        message = (
            f"The catalogue of {platform} does not say whether buckets in this region take the "
            "account-regional namespace, so infra cannot name the bucket of this stage "
            "(fail-closed). Choose another region; the gap is a bug of infra's catalogue." + _SEE
        )
    return NameProblem(message, "region")


def _affix_problem(name: str, rules: NameKindRules, platform: str) -> NameProblem | None:
    if any(name.startswith(prefix) for prefix in rules.reserved_prefixes):
        message = (
            f"A name of this component would start with a prefix that {platform} reserves. The "
            "start of every name is the client identifier of client.yaml (shortened in a long "
            "name), then the project and the environment, so another component identifier "
            "does not help: with these client, project and environment identifiers, "
            f"resources of this kind cannot be named on {platform}. Use another platform for "
            "this stage, or other identifiers for a new project." + _SEE
        )
        return NameProblem(message, "name")
    if any(name.endswith(suffix) for suffix in rules.reserved_suffixes):
        message = (
            f"A name of this component would end with a suffix that {platform} reserves; "
            "choose another component identifier." + _SEE
        )
        return NameProblem(message, "name")
    return None


# The advice of every NAMES-LOCK-001 (plan Z1.3.6b, D4): a file to restore, never an edit.
RESTORE_LOCK: Final = (
    " Restore generated/names.lock.yaml from the history of the repository; infra writes "
    "that file, and editing it never renames an existing resource. See "
    "docs/formats/names-lock.md."
)
_PLACE: Final = (
    "A bucket in generated/names.lock.yaml keeps its name only in the account and region it "
    "was made in, and the account of this environment in project.yaml or spec.region of "
    "this stage differs from that place. Restore them, or the lock, from the history of "
    "the repository: moving an existing bucket to another account or region is a "
    "migration, not a change of names (ADR-021). See docs/formats/names-lock.md."
)
# Plan Z1.3.4c, D5, D7: the place of a bucket of a platform with the suffix of the project.
_PROJECT_PLACE: Final = (
    "A bucket in generated/names.lock.yaml keeps its name only in the project it was made "
    "in, and its name does not end with the suffix of the project of this environment in "
    "project.yaml. Restore project.yaml, or the lock, from the history of the repository: "
    "moving an existing bucket to another project is a migration, not a change of names "
    "(ADR-021). See docs/formats/names-lock.md."
)


def frozen_form(kind: NameKind, name: str) -> bool:
    """Whether ``name`` has the alphabet of a frozen name of ``kind`` (D9)."""
    return _FROZEN["bucket" if kind == "bucket" else "other"].fullmatch(name) is not None


def _lock_problem(message: str) -> LockProblem:
    return LockProblem(LOCK_PLACE, message)


def _frozen(
    frozen: FrozenName,
    kind: NameKind,
    rules: NameKindRules,
    placement: Placement,
    naming: Naming,
) -> ResourceName | LockProblem:
    """The frozen name, checked only against its kind and namespace (D9; review r1,
    condition 5); ``LockProblem`` when it cannot belong to this kind and place (plan
    Z1.3.6b, D6), and a bucket of a platform with the suffix of the project must end with
    the suffix of the stage's project (plan Z1.3.4c, D5). ``ValueError`` for another kind
    than the call's and an account that is not 12 digits or a project that is not a UUID:
    bugs of the caller (the kind is a key of the lock, the account comes from project.yaml,
    whose model checks it)."""
    if frozen.kind != kind:
        msg = "a frozen name of another kind than the call's"
        raise ValueError(msg)
    if not frozen_form(kind, frozen.name):
        return _lock_problem(
            "A name in generated/names.lock.yaml is outside the alphabet of its kind on this "
            "platform." + RESTORE_LOCK
        )
    if len(frozen.name) > rules.max_length:
        return _lock_problem(
            "A name in generated/names.lock.yaml is longer than its kind allows on this "
            f"platform ({rules.max_length} characters)." + RESTORE_LOCK
        )
    space = naming.bucket_namespace if kind == "bucket" else None
    if (space is None) != (frozen.namespace is None):
        return _lock_problem(
            "A name in generated/names.lock.yaml has a namespace that does not fit its kind on "
            "this platform: a bucket of a platform with namespaces of buckets has one, any "
            "other name has none (null)." + RESTORE_LOCK
        )
    if frozen.namespace is not None:
        # The provider's expression, with any account and region (review r1, remark 1).
        regional = _ACCOUNT_REGIONAL.fullmatch(frozen.name) is not None
        if frozen.namespace == "account-regional":
            tail = _regional_tail(placement.account, placement.region)
            if not (regional and frozen.name.endswith(tail)):
                return _lock_problem(_PLACE)
        if frozen.namespace == "global" and regional:
            return _lock_problem(
                "A bucket in generated/names.lock.yaml is marked global, but its name has the "
                "form of the account-regional namespace, which the provider reads as "
                "account-regional." + RESTORE_LOCK
            )
    if (
        kind == "bucket"
        and naming.bucket_suffix is not None
        and not frozen.name.endswith(_project_tail(placement.account))
    ):
        return _lock_problem(_PROJECT_PLACE)
    return ResourceName(kind, frozen.name, False, frozen.namespace, _scope(rules, kind, placement))


@overload
def resource_name(
    logical: LogicalName,
    kind: NameKind,
    placement: Placement,
    catalog: Catalog,
    *,
    frozen: None = None,
) -> ResourceName | NameProblem: ...


@overload
def resource_name(
    logical: LogicalName,
    kind: NameKind,
    placement: Placement,
    catalog: Catalog,
    *,
    frozen: FrozenName | None,
) -> ResourceName | NameProblem | LockProblem: ...


def resource_name(
    logical: LogicalName,
    kind: NameKind,
    placement: Placement,
    catalog: Catalog,
    *,
    frozen: FrozenName | None = None,
) -> ResourceName | NameProblem | LockProblem:
    """The name of one kind for ``logical`` at ``placement``, or why it cannot be made; with
    ``frozen``, the frozen name or why it does not fit (plan Z1.3.6b, D6)."""
    if placement.platform != catalog.platform:
        msg = "the placement is on another platform than the catalogue"
        raise ValueError(msg)
    naming = catalog.naming
    if naming is None:
        return _no_rules(catalog.platform)
    rules = naming.kinds.get(kind)
    if rules is None:
        msg = "a kind of name without rules in the catalogue"
        raise ValueError(msg)
    if frozen is not None:
        return _frozen(frozen, kind, rules, placement, naming)
    tail = ""
    namespace: Namespace | None = None
    space = naming.bucket_namespace
    if kind == "bucket" and space is not None:
        problem = _region_problem(space, catalog.platform, placement.region)
        if problem is not None:
            return problem
        tail = _regional_tail(placement.account, placement.region)
        namespace = space.default
    elif kind == "bucket" and naming.bucket_suffix is not None:
        tail = _project_tail(placement.account)
    logical_part, shortened = shorten(logical, rules.max_length - len(tail))
    name = logical_part + tail
    problem = _affix_problem(name, rules, catalog.platform)
    if problem is not None:
        return problem
    return ResourceName(kind, name, shortened, namespace, _scope(rules, kind, placement))


_NO_FROZEN: Final[Mapping[NameKind, FrozenName]] = MappingProxyType({})


@overload
def component_names(
    component_type: str, logical: LogicalName, placement: Placement, catalog: Catalog
) -> tuple[ResourceName, ...] | NameProblem: ...


@overload
def component_names(
    component_type: str,
    logical: LogicalName,
    placement: Placement,
    catalog: Catalog,
    *,
    frozen: Mapping[NameKind, FrozenName],
) -> tuple[ResourceName, ...] | NameProblem | LockProblem: ...


def component_names(
    component_type: str,
    logical: LogicalName,
    placement: Placement,
    catalog: Catalog,
    *,
    frozen: Mapping[NameKind, FrozenName] = _NO_FROZEN,
) -> tuple[ResourceName, ...] | NameProblem | LockProblem:
    """Every name of a component of ``component_type``, in the order of ``NAME_KINDS``, or
    the first problem in that order (D2). A frozen name of ``frozen`` wins in its kind; a
    kind without one is computed, and an entry of a kind the type does not have is left
    alone (plan Z1.3.6b, D6; Z1.5.2 decides what a render does with it)."""
    naming = catalog.naming
    if naming is None:
        if placement.platform != catalog.platform:
            msg = "the placement is on another platform than the catalogue"
            raise ValueError(msg)
        return _no_rules(catalog.platform)
    kinds = naming.components.get(component_type)
    if kinds is None:
        msg = "a type of component without kinds of names in the catalogue"
        raise ValueError(msg)
    names: list[ResourceName] = []
    for kind in sorted(kinds, key=NAME_KINDS.index):
        named = resource_name(logical, kind, placement, catalog, frozen=frozen.get(kind))
        if isinstance(named, (NameProblem, LockProblem)):
            return named
        names.append(named)
    return tuple(names)
