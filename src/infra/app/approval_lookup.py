"""Confirmed approvals in the decision log (ADR-043; plan Z1.8.3b, D6).

``find_confirmed`` answers whether the log holds an ``approval`` entry that ``match``
accepts, with the reading of ``find_last``: from the newest entry back, every link checked,
an entry this version cannot read is ``LOG-ENTRY-001`` and a broken chain ``GUARD-LOG-001``;
no error of the log becomes an answer. Only ``ApprovalEntry`` reaches ``match``.

- **Scope of a stage:** the newest matching entry of the stage's chain.
- **Scope of a project:** one listing of the project; its chains in the order of
  ``ChainRef.sort_key()`` (``bootstrap`` first, then by environment and stage); the first
  chain with a match gives its newest matching entry. An approval written in stage A answers
  a search for stage B.

An entry is **from the queue** when the log is the local queue before bootstrap or the entry
has ``queued: true``: the field alone is no proof, because the author of a file of the queue
sets it (S1). Such an entry matches only with ``accept_queued=True``, and the rule is part of
the predicate of the search, so a newer entry from the queue never hides an older trusted one
(R2-2). ``Confirmed`` carries the chain, the entry with its ``seq`` and ``stored_at`` (one
``Found``) and the same value of "from the queue".

``evaluate_approvals`` is the evaluation for a package (D7): for each required approval of a
plan it builds the expected ``resource-action`` document of the stage and looks for an entry
with that ``document_hash`` in the stage's chain. It runs no plan and takes no runner, plan or
``plan.bin``: a plan, an approval and a package without a new plan (N-043-1).
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from infra.app.decision_log import Found, find_listed
from infra.domain.approval.document import document_hash, resource_action_document
from infra.domain.approval.resource import RequiredApproval, requirements_of
from infra.domain.log.entry import ApprovalEntry, Entry
from infra.domain.log.keys import ChainRef
from infra.ports.decision_log import DecisionLogReader


@dataclass(frozen=True)
class StageScope:
    chain: ChainRef


@dataclass(frozen=True)
class ProjectScope:
    client: str
    project: str


@dataclass(frozen=True)
class Confirmed:
    """A matching approval entry; ``found`` is one entry with its ``seq`` and ``stored_at``."""

    found: Found
    chain: ChainRef
    queued: bool


def from_queue(log: DecisionLogReader, entry: Entry) -> bool:
    """Whether ``entry`` comes from the local queue (S1): one rule for the match and the
    result (W14)."""
    return log.local_queue or entry.queued


def find_confirmed(
    log: DecisionLogReader,
    scope: StageScope | ProjectScope,
    match: Callable[[ApprovalEntry], bool],
    *,
    accept_queued: bool,
) -> Confirmed | None:
    """The approval entry ``match`` accepts in ``scope`` (see the module), or None."""

    def accepted(entry: Entry) -> bool:
        if not isinstance(entry, ApprovalEntry):
            return False
        return (accept_queued or not from_queue(log, entry)) and match(entry)

    if isinstance(scope, StageScope):
        chains: tuple[ChainRef, ...] = (scope.chain,)
        listing = log.list_chain(scope.chain)
    else:
        listing = log.list_project()
        ours = {
            item.chain
            for item in listing.entries
            if (item.chain.client, item.chain.project) == (scope.client, scope.project)
        }
        chains = tuple(sorted(ours, key=ChainRef.sort_key))
    for chain in chains:
        found = find_listed(log, chain, listing, accepted)
        if found is not None:
            return Confirmed(found=found, chain=chain, queued=from_queue(log, found.entry))
    return None


@dataclass(frozen=True)
class ApprovalEvaluation:
    granted: tuple[str, ...]  # sorted hashes of the documents: ``approvals`` of a package entry
    missing: tuple[RequiredApproval, ...]  # in the order of the requirements


def _with_hash(digest: str) -> Callable[[ApprovalEntry], bool]:
    return lambda entry: entry.approval.document_hash == digest


def evaluate_approvals(
    log: DecisionLogReader,
    chain: ChainRef,
    requirements: Sequence[RequiredApproval],
    *,
    spec_hash: str,
    plan_hash: str,
    accept_queued: bool,
) -> ApprovalEvaluation:
    """Which ``requirements`` have a confirmed approval in the log of ``chain`` (see the module).

    ``plan_hash`` is the hash the caller computes from the ``plan.bin`` it packs and
    ``spec_hash`` the hash of the current specification; values from a report of a run only
    serve the caller for a comparison (S3). ``requirements`` is the list of
    ``requirements_of``: another order or a repetition is a bug in the caller (ValueError),
    raised before any reading. An empty list reads nothing. Errors of the log pass unchanged.
    """
    listed = tuple(requirements)
    if requirements_of(listed) != listed:
        msg = "the requirements must be the sorted list of requirements_of"
        raise ValueError(msg)
    granted: list[str] = []
    missing: list[RequiredApproval] = []
    for requirement in listed:
        expected = resource_action_document(
            requirement,
            client=chain.client,
            project=chain.project,
            environment=chain.environment,
            stage=chain.stage,
            spec_hash=spec_hash,
            plan_hash=plan_hash,
        )
        digest = document_hash(expected)
        found = find_confirmed(
            log, StageScope(chain), _with_hash(digest), accept_queued=accept_queued
        )
        if found is None:
            missing.append(requirement)
        else:
            granted.append(digest)
    return ApprovalEvaluation(granted=tuple(sorted(granted)), missing=tuple(missing))
