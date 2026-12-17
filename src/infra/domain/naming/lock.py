"""``generated/names.lock.yaml``: the names infra gave to the resources of a stage (ADR-021;
plan Z1.3.6b, D1-D8, D12).

One file per stage, in its ``generated/`` directory (``LOCK_PATH``), part of ``render_hash``
(ADR-020). It maps the member of the environment (an environment's identifier, or
``project`` on the project level), the component's identifier and the kind of name to the
name and its namespace. A name in it wins over the computed one (``frozen_names``,
``component_names(…, frozen=…)``), so an existing resource keeps its name whatever the
rules of a later version.

infra writes the file with the emitter of ``infra.domain.yaml_output`` and a fixed header
(D12), and reads it as untrusted data (ADR-045): the strict reader of
``infra.domain.yaml_input``, the model with ``extra="forbid"`` and patterns, then the
canonical check, the file's bytes equal to what the emitter writes for its model (D2):
the file in a diff is exactly what infra reads. A file that passes them may still be one
that does not belong to its place; that is ``NAMES-LOCK-001`` on use (``frozen_names``,
``component_names``).

Codes (D4): ``INPUT-READ-001`` and ``INPUT-YAML-00x`` (source ``input``) and
``INPUT-SCHEMA-001`` (source ``names``) are errors, with the advice to restore the file
(D5); ``NAMES-LOCK-001`` (the name does not fit its place), ``NAMES-LOCK-002`` (not
infra's writing), ``NAMES-LOCK-003`` (a fixed name of a role of infra) and
``NAMES-LOCK-004`` (no file or no entry where a caller needs the name of an existing
resource; plan Z1.11.7h, D6) block (exit code 2, ADR-010). Messages and locations never hold
a value of the file (invariants 8 and 9).

No I/O (ADR-028): the adapter of files reads the bytes (Z1.5.2) and writes them (Z1.5.9).
"""

from collections.abc import Iterable, Mapping
from typing import Annotated, Any, Final, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError

from infra.domain.catalog.models import NAME_KINDS, NameKind
from infra.domain.human_file import SCHEMA, data_path
from infra.domain.naming.names import (
    LOCK_PLACE,
    RESTORE_LOCK,
    FrozenName,
    LockProblem,
    Namespace,
    ResourceName,
)
from infra.domain.naming.reserved import FIXED_ROLE_NAMES
from infra.domain.results import Finding, Location
from infra.domain.tenancy.ids import ClientId, Identifier, ProjectId, id_problem
from infra.domain.yaml_input import MAX_BYTES, READ, DataPath, Parsed, parse
from infra.domain.yaml_output import dump_yaml

__all__ = [
    "HEADER",
    "LOCK_FIXED_ROLE",
    "LOCK_MISSING",
    "LOCK_NOT_CANONICAL",
    "LOCK_PATH",
    "LOCK_PLACE",
    "NAME_MAX",
    "SOURCE",
    "TOOL_FILE",
    "LockMetadata",
    "LockedName",
    "NamesLock",
    "frozen_names",
    "lock_finding",
    "lock_missing_finding",
    "lock_place_problem",
    "merged_lock",
    "names_lock_bytes",
    "read_names_lock",
]

# Relative to the directory of the stage (D12).
LOCK_PATH: Final = "generated/names.lock.yaml"
LOCK_NOT_CANONICAL: Final = "NAMES-LOCK-002"
LOCK_FIXED_ROLE: Final = "NAMES-LOCK-003"
LOCK_MISSING: Final = "NAMES-LOCK-004"
SOURCE: Final = "names"
# Fixed lines, printable ASCII, without a version of infra or a date (D12): they are part
# of the bytes of the canonical check, so changing them is an incompatible change of the
# format, like a change of the emitter's style (review r1 of the plan, remark 3).
HEADER: Final[tuple[str, ...]] = (
    "# The names infra gave to the resources of this stage. infra writes this",
    "# file: do not edit it. A name here is kept, whatever the rules of names of a later",
    "# version, so an existing resource is never renamed. If the file changed by hand,",
    "# restore it from the history of the repository (docs/formats/names-lock.md of infra).",
)
# The longest frozen name: the longest kind of any catalogue today is 64 characters (an
# IAM role); 128 leaves room and stays within the emitter's VALUE_MAX.
NAME_MAX: Final = 128
# The alphabet of frozen names of every kind (D1): the bucket's '[a-z0-9.-]' is the widest.
# No '$', '{', quote, space or line break, so a name cannot change the HCL it goes into
# (ADR-045). The pattern is Pydantic's (Rust): '$' ends the text, never before a '\n'.
_LOCK_NAME = r"^[a-z0-9][a-z0-9.-]*[a-z0-9]$"
# Appended to every INPUT-* finding of the lock (D5).
TOOL_FILE: Final = (
    " infra writes generated/names.lock.yaml: restore it from the history of the repository "
    "instead of editing it (docs/formats/names-lock.md)."
)
_CANONICAL = (
    "generated/names.lock.yaml is not as infra writes it (a comment, the order or quotes of "
    "keys, the indentation or a character differs), so infra does not trust it." + RESTORE_LOCK
)
_CRLF = (
    "generated/names.lock.yaml has CRLF line endings, and infra writes LF only. Add "
    "'* text=auto eol=lf' to .gitattributes (infra init writes it), then check the file out "
    "again; otherwise restore it from the history of the repository. See "
    "docs/formats/names-lock.md."
)
_BOM = (
    "generated/names.lock.yaml starts with a byte order mark (BOM), which infra never "
    "writes: an editor saved it." + RESTORE_LOCK
)
_ROLE = (
    "A name in generated/names.lock.yaml equals a fixed name of a role of infra (ADR-016, "
    "ADR-053), which is never the name of a resource of a component." + RESTORE_LOCK
)
_MISSING = (
    "generated/names.lock.yaml of the stage {what}, so infra does not know the name of an "
    "existing resource, and it never computes one instead. If the stage was never rendered, "
    "start with infra bootstrap." + RESTORE_LOCK
)
_OTHER_PROJECT = (
    "metadata of generated/names.lock.yaml names another client or project than client.yaml "
    "and project.yaml of this repository, so its names do not belong here." + RESTORE_LOCK
)
# The words of the format that a location may show; any other key of the file is <key>.
_WORDS: Final = frozenset(
    {"apiVersion", "kind", "metadata", "client", "project", "names", "name", "namespace"}
    | set(NAME_KINDS)
)
_SCHEMA_TEXT: Final[Mapping[str, str]] = {
    "missing": "This field is required.",
    "extra_forbidden": "Unknown field; see docs/formats/names-lock.md for the fields.",
    "string_type": "Must be text.",
    "string_pattern_mismatch": "The value does not have the required format.",
    "string_too_short": "The value is too short.",
    "string_too_long": "The value is too long.",
    "dict_type": "Must be a mapping.",
    "model_type": "Must be a mapping.",
    "model_attributes_type": "Must be a mapping.",
    "too_short": "Must not be empty.",
}


def _not_empty[K, V](value: Mapping[K, V]) -> Mapping[K, V]:
    if not value:
        msg = "must have at least one entry"
        raise ValueError(msg)
    return value


class _LockModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


LockName = Annotated[str, Field(pattern=_LOCK_NAME, max_length=NAME_MAX)]


class LockedName(_LockModel):
    """One frozen name and its namespace (``null`` for every name but a bucket of a platform
    with namespaces of buckets; ``component_names`` checks which on use)."""

    name: LockName
    namespace: Namespace | None


class LockMetadata(_LockModel):
    client: ClientId
    project: ProjectId


_Kinds = Annotated[Mapping[NameKind, LockedName], AfterValidator(_not_empty)]
_Components = Annotated[Mapping[Identifier, _Kinds], AfterValidator(_not_empty)]


class NamesLock(_LockModel):
    """``generated/names.lock.yaml``: every field required, no defaults, maps not empty."""

    api_version: Literal["infra/v0"] = Field(alias="apiVersion")
    kind: Literal["NamesLock"]
    metadata: LockMetadata
    names: Annotated[Mapping[Identifier, _Components], AfterValidator(_not_empty)]


def names_lock_bytes(lock: NamesLock) -> bytes:
    """The bytes infra writes for ``lock``: the header and the emitter's YAML (D12)."""
    return dump_yaml(lock, header=HEADER)


def _with_advice(found: Finding) -> Finding:
    return Finding(
        source=found.source,
        severity=found.severity,
        code=found.code,
        message=found.message + TOOL_FILE,
        location=found.location,
    )


def _field(path: DataPath) -> str | None:
    """A path of the file with the words of the format only: a key from the file's data
    (an identifier, a number) is ``<key>`` (review r1 of the plan, condition 7)."""
    shown = ".".join(step if isinstance(step, str) and step in _WORDS else "<key>" for step in path)
    return shown or None


def _location(parsed: Parsed, path: DataPath) -> Location:
    position = parsed.position(path)
    line, column = position if position is not None else (None, None)
    return Location(path=parsed.path, line=line, column=column, field=_field(path))


def _schema_message(error: Mapping[str, Any]) -> str:
    kind = str(error["type"])
    if kind in _SCHEMA_TEXT:
        return _SCHEMA_TEXT[kind]
    if kind == "literal_error":  # Pydantic names the expected values only
        return str(error["msg"]) + "."
    if kind == "value_error":  # the fixed text of the model's validators
        return str(error["msg"]).removeprefix("Value error, ").capitalize() + "."
    return f"The value is not valid ({kind})."


def _schema(exc: ValidationError, parsed: Parsed) -> tuple[Finding, ...]:
    found = {
        Finding(
            source=SOURCE,
            severity="error",
            code=SCHEMA,
            message=_schema_message(error) + TOOL_FILE,
            location=_location(parsed, data_path(NamesLock, error["loc"])),
        )
        for error in exc.errors(include_input=False, include_url=False)
    }
    return tuple(sorted(found, key=Finding.sort_key))


def _read_error(message: str, path: str) -> tuple[None, tuple[Finding, ...]]:
    found = Finding(
        source="input",
        severity="error",
        code=READ,
        message=message + TOOL_FILE,
        location=Location(path=path),
    )
    return None, (found,)


def _blocked(code: str, message: str, location: Location) -> Finding:
    return Finding(source=SOURCE, severity="blocked", code=code, message=message, location=location)


def _canonical(lock: NamesLock, data: bytes, path: str) -> Finding | None:
    try:
        written = names_lock_bytes(lock)
    except ValueError, TypeError, AssertionError:  # a model the emitter cannot write
        written = None
    if written == data:
        return None
    if b"\r" in data:
        message = _CRLF
    elif data.startswith(b"\xef\xbb\xbf"):
        message = _BOM
    else:
        message = _CANONICAL
    return _blocked(LOCK_NOT_CANONICAL, message, Location(path=path))


def read_names_lock(data: bytes, path: str) -> tuple[NamesLock | None, tuple[Finding, ...]]:
    """The lock in ``data`` (the bytes of the file at ``path``, relative to the root of the
    repository) and its findings; the model is None when there is any (D2).

    In order, each step ending the read with its findings: the size and UTF-8
    (``INPUT-READ-001``), the strict reader (``INPUT-YAML-00x``), the model
    (``INPUT-SCHEMA-001``), the canonical check (``NAMES-LOCK-002``), the fixed names of
    roles (``NAMES-LOCK-003``). Never raises for any bytes (review r1, condition 4).
    """
    if len(data) > MAX_BYTES:
        return _read_error("The file is larger than 1 MiB.", path)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return _read_error("The file is not UTF-8.", path)
    parsed = parse(text, path)
    if parsed.findings:
        return None, tuple(_with_advice(found) for found in parsed.findings)
    try:
        lock = NamesLock.model_validate(parsed.data)
    except ValidationError as exc:
        return None, _schema(exc, parsed)
    problem = _canonical(lock, data, path)
    if problem is not None:
        return None, (problem,)
    roles = tuple(
        _blocked(LOCK_FIXED_ROLE, _ROLE, _location(parsed, ("names", env, comp, kind, "name")))
        for env, components in sorted(lock.names.items())
        for comp, kinds in sorted(components.items())
        for kind, locked in sorted(kinds.items())
        if locked.name in FIXED_ROLE_NAMES
    )
    if roles:
        return None, roles
    return lock, ()


def lock_place_problem(lock: NamesLock, client: str, project: str) -> LockProblem | None:
    """``NAMES-LOCK-001`` for a lock of another client or project (D4), else None."""
    if (lock.metadata.client, lock.metadata.project) != (client, project):
        return LockProblem(LOCK_PLACE, _OTHER_PROJECT)
    return None


def frozen_names(
    lock: NamesLock, *, client: str, project: str, environment: str, component: str
) -> Mapping[NameKind, FrozenName] | LockProblem:
    """The frozen names of one component for ``component_names(…, frozen=…)``, by kind
    (empty for a component without entries), or ``NAMES-LOCK-001`` for a lock of another
    client or project: no name of a lock reaches a render without that check (review r1
    of the plan, condition 1)."""
    problem = lock_place_problem(lock, client, project)
    if problem is not None:
        return problem
    kinds = lock.names.get(environment, {}).get(component, {})
    return {kind: FrozenName(kind, item.name, item.namespace) for kind, item in kinds.items()}


def merged_lock(
    lock: NamesLock | None,
    client: str,
    project: str,
    entries: Iterable[tuple[str, str, ResourceName]],
) -> NamesLock:
    """``lock`` with the new ``entries`` (environment member, component, name) (D7).

    An entry already in the lock stays as it is, and no entry is ever removed: pruning is
    Z1.11.8. ``ValueError`` (a bug of the caller, who uses ``frozen_names`` first) for a
    lock of another client or project, an entry that differs from the one in the lock, a
    fixed name of a role, a name or key outside the format, and for no lock and no entries.
    """
    if lock is not None and lock_place_problem(lock, client, project) is not None:
        msg = "the lock belongs to another client or project"
        raise ValueError(msg)
    names: dict[str, dict[str, dict[str, dict[str, str | None]]]] = {
        env: {
            comp: {kind: item.model_dump() for kind, item in kinds.items()}
            for comp, kinds in components.items()
        }
        for env, components in (lock.names.items() if lock is not None else ())
    }
    for env, comp, named in entries:
        if named.name in FIXED_ROLE_NAMES:
            msg = "a name of a component equals a fixed name of a role of infra"
            raise ValueError(msg)
        item = {"name": named.name, "namespace": named.namespace}
        kinds = names.setdefault(env, {}).setdefault(comp, {})
        if kinds.setdefault(named.kind, item) != item:
            msg = "a new name differs from the frozen name of the same entry"
            raise ValueError(msg)
    if not names:
        msg = "a lock needs at least one name"
        raise ValueError(msg)
    data = {
        "apiVersion": "infra/v0",
        "kind": "NamesLock",
        "metadata": {"client": client, "project": project},
        "names": names,
    }
    try:
        return NamesLock.model_validate(data)
    except ValidationError:
        msg = "a name, an identifier or a namespace outside the format of the lock"
        raise ValueError(msg) from None


def lock_finding(
    problem: LockProblem, path: str, *, entry: tuple[str, str, NameKind] | None = None
) -> Finding:
    """The blocking finding of ``problem`` for the lock at ``path`` (relative to the root of
    the repository). ``entry`` (environment member, component, kind), from the caller's own
    spec.yaml and project.yaml, shows which entry of the file it is (review r1, condition
    8); ``ValueError`` for an entry that is not identifiers."""
    shown = None
    if entry is not None:
        environment, component, kind = entry
        if id_problem(environment) or id_problem(component) or kind not in NAME_KINDS:
            msg = "an entry of the lock is identifiers and a kind of name"
            raise ValueError(msg)
        shown = f"names.{environment}.{component}.{kind}"
    return _blocked(problem.code, problem.message, Location(path=path, field=shown))


def lock_missing_finding(path: str, entry: tuple[str, str, NameKind] | None = None) -> Finding:
    """``NAMES-LOCK-004``: the caller needs the name a resource already has, and there is no
    lock at ``path`` or (with ``entry``, as in ``lock_finding``) no such entry in it."""
    what = "does not exist" if entry is None else "has no entry for this name"
    return lock_finding(LockProblem(LOCK_MISSING, _MISSING.format(what=what)), path, entry=entry)
