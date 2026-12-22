"""The hint for a ``tofu state pull`` that ended with an exit code other than 0 (plan
Z1.7.2a, D6, W7).

Every such end is ``GUARD-STATE-009``; stderr only picks a sentence of a closed list and never
goes into a message, because its text is no contract and may echo foreign data (invariant 9).
A name of a KMS error counts only whole, and when stderr names more than one kind, the hint is
``"other"``: an echoed name must not lead to the advice to run the bootstrap package.
"""

import re
from typing import Final, Literal

from pydantic import BaseModel

from infra.domain.state_guard.pulled import MODEL_CONFIG

type PullHint = Literal["wrong-key", "key-missing", "key-denied", "other"]

_HINTS: Final[dict[str, PullHint]] = {
    "IncorrectKeyException": "wrong-key",
    "NotFoundException": "key-missing",
    "AccessDeniedException": "key-denied",
}
_TOKEN: Final = re.compile(
    r"(?<![A-Za-z0-9_])(IncorrectKeyException|NotFoundException|AccessDeniedException)"
    r"(?![A-Za-z0-9_])"
)


class PullFailed(BaseModel):
    """``state pull`` failed; only the hint is kept, nothing of stderr."""

    model_config = MODEL_CONFIG

    hint: PullHint


def classify_pull_failure(stderr: str) -> PullFailed:
    """The hint of a failed ``state pull`` from its decoded stderr (D6); never raises."""
    found = {_HINTS[token] for token in _TOKEN.findall(stderr)}
    return PullFailed(hint=found.pop() if len(found) == 1 else "other")
