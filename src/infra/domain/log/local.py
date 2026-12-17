"""Paths of the decision log's local copies in the client repository (ADR-017; plan
Z1.11.7d, D1, D4).

The queue before bootstrap holds one file per entry of the stage ``bootstrap``:
``.infra/pending-log/<project>/_bootstrap/<NNNNNNNN>.json``, with the entry's bytes. The
path below ``.infra/pending-log/`` is the entry's object key without ``<client>/``: the
repository belongs to one client, so sending the queue (Z1.11.7f) maps a file to its key
one to one. The mirror's paths come with Z1.11.7e.
"""

import re
from pathlib import PurePosixPath
from typing import Final

from infra.domain.log.keys import BOOTSTRAP_SEGMENT, SEQ_MIN, ChainRef, check_seq
from infra.domain.tenancy.ids import id_problem

QUEUE_DIR: Final = PurePosixPath(".infra/pending-log")
# The temporary file of a write: ``create_new`` names it ``.<name>.infra-tmp-<16 hex>`` in
# the target's directory (tests/log/test_log_local.py ties the suffix to the adapter's).
TEMP_SUFFIX: Final = ".infra-tmp-"
_ENTRY = re.compile(r"([0-9]{8})\.json")
_TEMP = re.compile(r"\.([0-9]{8})\.json" + re.escape(TEMP_SUFFIX) + r"[0-9a-f]{16}")


def queue_project_dir(project: str) -> PurePosixPath:
    """``.infra/pending-log/<project>``; ValueError for a project that is no identifier."""
    problem = id_problem(project)
    if problem is not None:
        raise ValueError(f"project {problem}")
    return QUEUE_DIR / project


def queue_chain_dir(chain: ChainRef) -> PurePosixPath:
    """The queue's directory of ``chain``; ValueError for any chain but ``bootstrap``: only
    the project's bootstrap is written before the bucket exists (ADR-017)."""
    if chain.environment is not None:
        msg = "the local queue holds only the chain of the stage bootstrap"
        raise ValueError(msg)
    return queue_project_dir(chain.project) / BOOTSTRAP_SEGMENT


def queue_path(chain: ChainRef, seq: int) -> PurePosixPath:
    check_seq(seq)
    return queue_chain_dir(chain) / f"{seq:08d}.json"


def _seq(found: re.Match[str] | None) -> int | None:
    if found is None or int(found.group(1)) < SEQ_MIN:
        return None
    return int(found.group(1))


def queue_entry_seq(name: str) -> int | None:
    """The number of an entry's file name in canonical form, or None for any other name."""
    return _seq(_ENTRY.fullmatch(name))


def queue_temp_seq(name: str) -> int | None:
    """The number of the entry whose temporary file has this name, or None."""
    return _seq(_TEMP.fullmatch(name))


def is_queue_temp_name(name: str) -> bool:
    return queue_temp_seq(name) is not None
