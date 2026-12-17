"""The tags ``infra:*`` of a stage (ADR-021 r4; plan Z1.3.6b, D9; plan Z1.3.6d).

Every resource of a stage carries six tags, in this order: ``infra:client``,
``infra:project``, ``infra:env``, ``infra:stage``, ``infra:owner`` and ``infra:stack``, the
four first values joined by ``/``. One function gives them for every consumer: the
``default_tags`` of a render (Z1.5.3), the check "the account has a project already"
(ADR-036) and the search of a stage's resources (ADR-035), so no consumer builds them
itself.

The stages of bootstrap (ADR-033) have their own pairs: ``bootstrap`` belongs to the
environment ``project`` (the project level), ``bootstrap-<environment>`` to that
environment, and no other stage starting with ``RESERVED_PREFIX`` exists (DC2; the same
reservation as ``SPEC-STAGE-001``). Any other stage takes an environment of
``env_problem``.

The inputs come from validated models, so a ``ValueError`` is a bug of the caller (D9), yet
the function checks every input itself: a value outside the alphabet (``${``, a quote, a
newline) never reaches a tag, also from a caller that skips the model (ADR-045). Messages
are fixed text, never an input (invariants 8 and 9).

The bounds of each value and the characters of keys and values are public constants: the
catalogue's check (``catalog_problems``, plan Z1.3.6b, D11) reads them, so one source tells
both what this function gives and what a platform must hold. The function itself knows no
platform (invariant 6).
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from infra.domain.tenancy.ids import (
    BOOTSTRAP_PREFIX,
    ID_MAX,
    ID_MIN,
    OWNER_MAX,
    PROJECT_LEVEL,
    RESERVED_PREFIX,
    STAGE_MAX,
    env_problem,
    id_problem,
)

__all__ = [
    "PROJECT_STAGE",
    "STACK_SEPARATOR",
    "TAG_CLIENT",
    "TAG_ENV",
    "TAG_KEYS",
    "TAG_KEY_PUNCTUATION",
    "TAG_OWNER",
    "TAG_PROJECT",
    "TAG_STACK",
    "TAG_STAGE",
    "TAG_VALUE_LENGTHS",
    "TAG_VALUE_PUNCTUATION",
    "stack_tags",
]

TAG_CLIENT: Final = "infra:client"
TAG_PROJECT: Final = "infra:project"
TAG_ENV: Final = "infra:env"
TAG_STAGE: Final = "infra:stage"
TAG_OWNER: Final = "infra:owner"
TAG_STACK: Final = "infra:stack"
TAG_KEYS: Final[tuple[str, ...]] = (
    TAG_CLIENT,
    TAG_PROJECT,
    TAG_ENV,
    TAG_STAGE,
    TAG_OWNER,
    TAG_STACK,
)
STACK_SEPARATOR: Final = "/"
# The stage of the project level is the reserved prefix itself (ADR-033); bootstrap-<env> is
# BOOTSTRAP_PREFIX with the environment. A test ties both to the directory of bootstrap.
PROJECT_STAGE: Final = RESERVED_PREFIX

_MEMBER_LENGTHS: Final = {
    TAG_CLIENT: (ID_MIN, ID_MAX),
    TAG_PROJECT: (ID_MIN, ID_MAX),
    # An environment identifier or PROJECT_LEVEL, which is one too.
    TAG_ENV: (ID_MIN, ID_MAX),
    TAG_STAGE: (ID_MIN, STAGE_MAX),
}
# The shortest and the longest value of each key (D1): infra:stack joins the four members.
TAG_VALUE_LENGTHS: Final[Mapping[str, tuple[int, int]]] = MappingProxyType(
    {
        **_MEMBER_LENGTHS,
        TAG_OWNER: (ID_MIN, OWNER_MAX),
        TAG_STACK: (
            sum(low for low, _ in _MEMBER_LENGTHS.values())
            + len(STACK_SEPARATOR) * (len(_MEMBER_LENGTHS) - 1),
            sum(high for _, high in _MEMBER_LENGTHS.values())
            + len(STACK_SEPARATOR) * (len(_MEMBER_LENGTHS) - 1),
        ),
    }
)
# The characters beside lowercase ASCII letters and digits (D1): ':' in the keys; '-' of
# identifiers and the separator in the values.
TAG_KEY_PUNCTUATION: Final = "".join(
    sorted({char for key in TAG_KEYS for char in key if not char.isalnum()})
)
TAG_VALUE_PUNCTUATION: Final = "".join(sorted({"-", STACK_SEPARATOR}))


def _fits(value: object, low: int, high: int) -> bool:
    """Whether ``value`` is a string and an identifier of ``low`` to ``high`` characters;
    it takes ``object`` so a caller that skips the model gets ``ValueError`` too."""
    return isinstance(value, str) and id_problem(value, low, high) is None


def _pair_problem(environment: object, stage: str) -> str | None:
    """Why the stage does not belong to the environment (DC2), or None."""
    if not isinstance(environment, str):
        return "the environment must be an identifier"
    if stage == PROJECT_STAGE:
        if environment != PROJECT_LEVEL:
            return "the stage bootstrap belongs to the project level only"
        return None
    if stage.startswith(BOOTSTRAP_PREFIX):
        if stage != BOOTSTRAP_PREFIX + environment or env_problem(environment) is not None:
            return "a stage bootstrap-<environment> belongs to that environment only"
        return None
    if stage.startswith(RESERVED_PREFIX):
        return "a stage starting with 'bootstrap' is bootstrap or bootstrap-<environment> only"
    if env_problem(environment) is not None:
        return "the environment must be an identifier of an environment"
    return None


def stack_tags(
    *, client: str, project: str, environment: str, stage: str, owner: str
) -> Mapping[str, str]:
    """The six tags ``infra:*`` of a stage, in the order of ``TAG_KEYS``, read-only.

    ``ValueError`` (fixed text, never an input) for a client, project or owner that is not
    an identifier of its length, a stage that is not a stage identifier, and a stage and
    environment that do not belong together (DC2).
    """
    if not (_fits(client, ID_MIN, ID_MAX) and _fits(project, ID_MIN, ID_MAX)):
        msg = "the client and the project must be identifiers"
        raise ValueError(msg)
    if not _fits(stage, ID_MIN, STAGE_MAX):
        msg = "the stage must be a stage identifier"
        raise ValueError(msg)
    if not _fits(owner, ID_MIN, OWNER_MAX):
        msg = "the owner must be an identifier of the owner (OwnerId)"
        raise ValueError(msg)
    problem = _pair_problem(environment, stage)
    if problem is not None:
        raise ValueError(problem)
    members = (client, project, environment, stage)
    values = (*members, owner, STACK_SEPARATOR.join(members))
    return MappingProxyType(dict(zip(TAG_KEYS, values, strict=True)))
