"""The rules of the state guard (plan Z1.7.2a, D4, D5, D8; ADR-004, ADR-013, ADR-035, ADR-040).

``judge_lock`` runs on the ``.tflock`` object before ``state pull`` (ADR-004), ``judge_state`` on
what ``state pull`` gave. Every decision to go on is one cell of the table D4; anything else
is a block with exit code 2. The order: a failed pull (``GUARD-STATE-009``), an unreadable
state (``GUARD-STATE-008``), then the table. All codes are blocks, also those of the network or
of a new format of the state: the guard did not confirm the state, and stderr never picks a
code (D6). ``GUARD-STATE-006`` and ``GUARD-STATE-007`` stay apart: the first has no expected
first state, the second does not fit it, and ``infra state adopt`` (Z1.7.7) will change only
the advice of the first.

Messages may give a ``lineage`` and a ``serial``, which are not secret, and the place of the
state from ``StateBackend``, escaped to printable ASCII, so a block never fails on a key with an
odd character (FW3). Nothing comes from stderr or from the values of the state. The message
of ``GUARD-STATE-003`` carries the fields of the lock file, ``Who`` among them, which is
personal data (ADR-004): only the code of that block may go into the decision log.
"""

from collections.abc import Callable
from typing import Final, Literal, Never, NoReturn, Self

from pydantic import BaseModel, Field, model_validator

from infra.domain.approval.resource import ResourceAddress
from infra.domain.log.entry import SERIAL_MAX, Lineage
from infra.domain.render.state import StateBackend
from infra.domain.results import Finding, sanitize_text
from infra.domain.state_guard.lock import StateLock
from infra.domain.state_guard.pull_errors import PullFailed, PullHint
from infra.domain.state_guard.pulled import (
    MODEL_CONFIG,
    NoState,
    PulledState,
    UnreadableState,
)
from infra.domain.tenancy.ids import UUID_PATTERN

type StateCode = Literal[
    "GUARD-STATE-001",
    "GUARD-STATE-002",
    "GUARD-STATE-003",
    "GUARD-STATE-005",
    "GUARD-STATE-006",
    "GUARD-STATE-007",
    "GUARD-STATE-008",
    "GUARD-STATE-009",
]
type StateOkReason = Literal["no-state", "matches", "retired", "empty-first-state"]

_SHOWN_TEXT: Final = 300  # characters of a key in a message, before escaping
_SHOWN_ADDRESSES: Final = 3
_RESTORE: Final = (
    "Do not plan; check the versions of the state object and the decision log. Only a person "
    "restores a version."
)
_RECREATE: Final = (
    "infra does not take such a state until `infra state adopt` (a later version). After "
    "checking that the state belongs to this stage: recreate the stage (remove its resources "
    "and its state outside infra, then `infra plan`), or report the case."
)


def _sorted_addresses(addresses: tuple[str, ...]) -> tuple[str, ...]:
    if list(addresses) != sorted(set(addresses)):
        msg = "the addresses must be sorted and without repetitions"
        raise ValueError(msg)
    return addresses


class RegistryRecord(BaseModel):
    """The entry of the registry of states for the key of the stage (Z1.7.1; ADR-035)."""

    model_config = MODEL_CONFIG

    lineage: Lineage
    serial: int = Field(ge=0, le=SERIAL_MAX)
    retired: bool


class ExpectedFirstState(BaseModel):
    """The expected first state of the last open ``guard`` entry of the stage (ADR-013)."""

    model_config = MODEL_CONFIG

    state_key: str = Field(min_length=1)
    creates: tuple[ResourceAddress, ...]

    @model_validator(mode="after")
    def _sorted(self) -> Self:
        _sorted_addresses(self.creates)
        return self


class StateOk(BaseModel):
    """The plan may go on. ``"empty-first-state"`` writes no ``state record`` and is no proof
    of an execution (ADR-013, change of 2026-12-21)."""

    model_config = MODEL_CONFIG

    reason: StateOkReason


class FirstStateAccepted(BaseModel):
    """The first state of the package: the caller writes a ``state record`` with these two
    values, then goes on."""

    model_config = MODEL_CONFIG

    lineage: Lineage
    serial: int = Field(ge=0, le=SERIAL_MAX)


class StateBlocked(BaseModel):
    """A block with exit code 2. For ``GUARD-STATE-003`` the message holds personal data of the
    lock file (ADR-004): only ``code`` may go into the log."""

    model_config = MODEL_CONFIG

    code: StateCode
    finding: Finding

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        finding = self.finding
        if (finding.code, finding.severity, finding.source) != (self.code, "blocked", "guard"):
            msg = "the finding must be a block of the guard with the same code"
            raise ValueError(msg)
        return self


def _ascii(text: str) -> str:
    return sanitize_text(text[:_SHOWN_TEXT]).encode("ascii", "backslashreplace").decode("ascii")


def _state(backend: StateBackend) -> str:
    return _ascii(f"s3://{backend.bucket}/{backend.key}")


def _key(backend: StateBackend) -> str:
    return _ascii(
        f"alias/{backend.key_alias} of the {backend.key_of} in the account {backend.account}, "
        f"{backend.region}"
    )


def _blocked(code: StateCode, message: str) -> StateBlocked:
    finding = Finding(source="guard", severity="blocked", code=code, message=message)
    return StateBlocked(code=code, finding=finding)


def judge_lock(*, backend: StateBackend, lock: StateLock | None) -> StateBlocked | None:
    """``GUARD-STATE-003`` for every existing ``.tflock`` object; ``None`` without one.

    The message carries ``Who`` of the lock file, which is personal data (ADR-004): only the
    code of the block may go into the decision log, never the message.
    """
    if lock is None:
        return None
    # Each field is None or of a closed shape of printable ASCII (lock.py).
    fields = (("operation", lock.operation), ("who", lock.who), ("created", lock.created))
    shown = [f"{name}={'(not shown)' if value is None else value}" for name, value in fields]
    return _blocked(
        "GUARD-STATE-003",
        f"The state {_state(backend)} is locked: an operation of tofu holds its .tflock file. "
        "Wait until it ends; only a person removes an orphaned lock, with `tofu force-unlock` "
        f"outside infra. The lock file reports: {', '.join(shown)}.",
    )


_PULL_ADVICE: Final[dict[PullHint, Callable[[StateBackend], str]]] = {
    "wrong-key": lambda b: (
        f"the state is encrypted with another KMS key than {_key(b)}: the state of another "
        f"environment may lie under this key. {_RESTORE}"
    ),
    "key-missing": lambda b: (
        f"the KMS key {_key(b)} was not found. If you changed the environments in "
        "project.yaml, run the bootstrap package first; otherwise do not run it: compare the "
        "alias with generated/names.lock.yaml and report the case."
    ),
    "key-denied": lambda b: (
        f"the credentials may not use the KMS key {_key(b)}. Check the role of the stage and "
        "the policy of the key."
    ),
    "other": lambda b: (
        f"check the access to the bucket {b.bucket} and to the KMS key {_key(b)}; a network "
        "error ends here too."
    ),
}


def _pull_failed(backend: StateBackend, hint: PullHint) -> StateBlocked:
    advice = _PULL_ADVICE[hint](backend)
    return _blocked("GUARD-STATE-009", f"tofu state pull of {_state(backend)} failed: {advice}")


def _first(
    backend: StateBackend,
    pulled: NoState | PulledState,
    expected: ExpectedFirstState | None,
    other_lineages: frozenset[str],
) -> StateOk | FirstStateAccepted | StateBlocked:
    """A key without an entry in the registry (ADR-013, "the first state of a new stage")."""
    if isinstance(pulled, NoState):
        return StateOk(reason="no-state")
    where = _state(backend)
    ours = expected is not None and expected.state_key == backend.key
    if pulled.lineage in other_lineages:
        return _blocked(
            "GUARD-STATE-007" if ours else "GUARD-STATE-006",
            f"The state {where} has the lineage {pulled.lineage} of another key of this "
            "project: the state of another stage lies under this key. Do not run tofu on it; "
            "only a person restores the version of the object, after checking the decision log.",
        )
    if expected is None or expected.state_key != backend.key:
        return _blocked(
            "GUARD-STATE-006",
            f"The state {where} has no entry in the decision log and no expected first state "
            f"of this key. {_RECREATE}",
        )
    if pulled.empty:
        return StateOk(reason="empty-first-state")
    outside = sorted(set(pulled.addresses) - set(expected.creates))
    if pulled.addresses and not outside and pulled.outside_grammar == pulled.deposed == 0:
        return FirstStateAccepted(lineage=pulled.lineage, serial=pulled.serial)
    found = [
        f"{len(outside)} address(es) outside the package"
        + (f" ({', '.join(outside[:_SHOWN_ADDRESSES])})" if outside else ""),
        f"{pulled.outside_grammar} instance(s) outside the grammar of addresses",
        f"{pulled.deposed} deposed object(s)",
    ]
    return _blocked(
        "GUARD-STATE-007",
        f"The state {where} is not the first state of the package of this stage: "
        f"{'; '.join(found)}. {_RECREATE}",
    )


def _known(
    backend: StateBackend, pulled: NoState | PulledState, record: RegistryRecord
) -> StateOk | StateBlocked:
    """A key with an entry in the registry; a retired one skips the rule of the empty state
    (ADR-035)."""
    where = _state(backend)
    if isinstance(pulled, PulledState):
        if pulled.lineage != record.lineage:
            return _blocked(
                "GUARD-STATE-001",
                f"The state {where} has the lineage {pulled.lineage}, the decision log "
                f"{record.lineage}: it was replaced or belongs to another stage. {_RESTORE}",
            )
        if pulled.serial < record.serial:
            return _blocked(
                "GUARD-STATE-002",
                f"The state {where} has the serial {pulled.serial}, lower than {record.serial} "
                f"in the decision log: it was rolled back to an older version. {_RESTORE}",
            )
    if record.retired:
        return StateOk(reason="retired")
    if isinstance(pulled, PulledState) and not pulled.empty:
        return StateOk(reason="matches")
    return _blocked(
        "GUARD-STATE-005",
        f"The state {where} is empty, but the decision log has a state of this stage: its "
        "resources or its state were removed outside infra. First check the versions of the "
        "state object and the decision log; only a person restores a version. Retiring the "
        "stage cannot be undone: its identifier never comes back.",
    )


def _unknown(_: Never) -> NoReturn:
    """``assert_never`` without the ``repr`` of the value, which may be a decrypted state, in
    the exception (invariant 8)."""
    msg = "pulled must be a result of the readers of the state guard"
    raise TypeError(msg)


def judge_state(
    *,
    backend: StateBackend,
    pulled: PulledState | NoState | UnreadableState | PullFailed,
    record: RegistryRecord | None,
    expected: ExpectedFirstState | None,
    other_lineages: frozenset[str],
) -> StateOk | FirstStateAccepted | StateBlocked:
    """The decision of the state guard (D4, D5).

    ``other_lineages`` holds the ``lineage`` of every other key of the project in the
    registry, retired ones too; a value that is not a lowercase UUID blocks. The rule of the
    first state stops a mistake and a copy of another stage's state, not a person who holds
    write access to the state and the key: such a person can also give the state a fresh
    ``lineage``, or a ``serial`` close to its maximum, which makes the next apply unreadable
    (``GUARD-STATE-008``) and every restored older version ``GUARD-STATE-002``; the way out is
    the break-glass package, not infra.
    """
    match pulled:
        case PullFailed():
            return _pull_failed(backend, pulled.hint)
        case UnreadableState():
            return _blocked(
                "GUARD-STATE-008",
                f"The output of tofu state pull of {_state(backend)} is not a state of version "
                f"4 with valid fields (wrong: {pulled.reason}). Report the error with the "
                "version of tofu.",
            )
        case NoState() | PulledState():
            if not all(type(x) is str and UUID_PATTERN.fullmatch(x) for x in other_lineages):
                return _blocked(
                    "GUARD-STATE-008",
                    f"The registry of states gave a lineage of another key of the project of "
                    f"{_state(backend)} that is not a lowercase UUID. Report the error.",
                )
            if record is None:
                return _first(backend, pulled, expected, other_lineages)
            return _known(backend, pulled, record)
        case _:
            _unknown(pulled)
