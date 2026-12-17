"""Keys of the decision log in the project's backend (ADR-017; plan Z1.11.7a).

One object per entry: ``<client>/<project>/<environment>/<stage>/<NNNNNNNN>.json``, and
``<client>/<project>/_bootstrap/<NNNNNNNN>.json`` for the stage ``bootstrap`` of the
project level (P6). ``bootstrap-<environment>`` is an ordinary stage of its environment.
``_bootstrap`` can be no identifier, so the two forms never collide.
"""

import re
from dataclasses import dataclass
from typing import Final

from infra.domain.bootstrap.spec import BOOTSTRAP
from infra.domain.stage.state_key import stage_problem
from infra.domain.tenancy.ids import id_problem

SEQ_MIN: Final = 1
SEQ_MAX: Final = 99_999_999
BOOTSTRAP_SEGMENT: Final = "_bootstrap"
_FILE = re.compile(r"([0-9]{8})\.json")
_STAGE_SEGMENTS = 2  # <environment>/<stage>


@dataclass(frozen=True)
class ChainRef:
    """The chain of entries of one stage. Raises ValueError for parts that name no stage."""

    client: str
    project: str
    environment: str | None  # None exactly for the stage "bootstrap"
    stage: str

    def __post_init__(self) -> None:
        problem = id_problem(self.client)
        if problem is not None:
            raise ValueError(f"client {problem}")
        problem = stage_problem(self.project, self.environment, self.stage)
        if problem is not None:
            raise ValueError(problem)

    def sort_key(self) -> tuple[str, str, str, str]:
        return (self.client, self.project, self.environment or "", self.stage)

    def prefix(self) -> str:
        if self.environment is None:
            return f"{self.client}/{self.project}/{BOOTSTRAP_SEGMENT}/"
        return f"{self.client}/{self.project}/{self.environment}/{self.stage}/"


def check_seq(seq: int) -> None:
    if type(seq) is not int or not SEQ_MIN <= seq <= SEQ_MAX:
        msg = f"seq must be an integer from {SEQ_MIN} to {SEQ_MAX}"
        raise ValueError(msg)


def project_prefix(client: str, project: str) -> str:
    return f"{client}/{project}/"


def object_key(chain: ChainRef, seq: int) -> str:
    check_seq(seq)
    return f"{chain.prefix()}{seq:08d}.json"


def parse_object_key(client: str, project: str, key: str) -> tuple[ChainRef, int] | None:
    """The chain and number of a key of the project, or None for any other name.

    Only the canonical form counts: eight digits, ``.json``, identifiers of the format.
    """
    prefix = project_prefix(client, project)
    if not key.startswith(prefix):
        return None
    *parts, name = key[len(prefix) :].split("/")
    found = _FILE.fullmatch(name)
    if found is None or int(found.group(1)) < SEQ_MIN:
        return None
    if parts == [BOOTSTRAP_SEGMENT]:
        environment, stage = None, BOOTSTRAP
    elif len(parts) == _STAGE_SEGMENTS:
        environment, stage = parts[0], parts[1]
    else:
        return None
    try:
        chain = ChainRef(client, project, environment, stage)
    except ValueError:
        return None
    return chain, int(found.group(1))
