"""Hex digests, identifiers and policy codes shared by the decision log and the approval
document.

One module that both ``infra.domain.log`` and ``infra.domain.approval`` import, so the
approval document never imports the log (plan Z1.8.3a, condition 1): an entry of the log
carries a document, not the other way round.
"""

import re
from typing import Annotated

from pydantic import AfterValidator

SHA256_HEX = re.compile(r"[0-9a-f]{64}")
HEX16 = re.compile(r"[0-9a-f]{16}")
# A code AREA-NAME-NNN (ADR-010): ``policy_codes`` of a log entry and the codes that ask for
# an approval of a change (plan Z1.8.3b, D0).
POLICY_CODE = re.compile(r"[A-Z]+-[A-Z]+-[0-9]{3}")


def matching(pattern: re.Pattern[str], what: str) -> AfterValidator:
    """A validator that accepts only a full match of ``pattern``; the message never repeats
    the value."""

    def check(value: str) -> str:
        if not pattern.fullmatch(value):
            raise ValueError(f"must be {what}")
        return value

    return AfterValidator(check)


Sha256Hex = Annotated[str, matching(SHA256_HEX, "64 lowercase hex digits")]
Hex16 = Annotated[str, matching(HEX16, "16 lowercase hex digits")]
PolicyCode = Annotated[str, matching(POLICY_CODE, "a code AREA-NAME-NNN")]
