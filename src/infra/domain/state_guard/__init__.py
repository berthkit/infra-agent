"""The state guard without I/O (plan Z1.7.2a; ADR-004, ADR-013, ADR-035, ADR-040).

Readers of the output of ``tofu state pull``, of a ``.tflock`` object and of the error of
``state pull``, and the rules that turn them into a decision. Nothing here runs ``tofu``,
reads a bucket or writes the log: Z1.7.2b connects these functions to the adapters. No type
of this package holds a value of a decrypted state (invariant 8).
"""

from infra.domain.state_guard.lock import MAX_LOCK_BYTES, StateLock, read_lock
from infra.domain.state_guard.pull_errors import PullFailed, PullHint, classify_pull_failure
from infra.domain.state_guard.pulled import (
    NoState,
    PulledState,
    UnreadableReason,
    UnreadableState,
    read_pulled_state,
)
from infra.domain.state_guard.rules import (
    ExpectedFirstState,
    FirstStateAccepted,
    RegistryRecord,
    StateBlocked,
    StateCode,
    StateOk,
    StateOkReason,
    judge_lock,
    judge_state,
)

__all__ = [
    "MAX_LOCK_BYTES",
    "ExpectedFirstState",
    "FirstStateAccepted",
    "NoState",
    "PullFailed",
    "PullHint",
    "PulledState",
    "RegistryRecord",
    "StateBlocked",
    "StateCode",
    "StateLock",
    "StateOk",
    "StateOkReason",
    "UnreadableReason",
    "UnreadableState",
    "classify_pull_failure",
    "judge_lock",
    "judge_state",
    "read_lock",
    "read_pulled_state",
]
