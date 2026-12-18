"""``backend.tf`` and ``encryption.tf`` of a stage of an environment (ADR-001, ADR-003,
ADR-040; plan Z1.5.3c, D1, D2).

Where the state lies and which key encrypts it, the same for every platform of the stage:
the state is always in S3 of the account of the backend (ADR-027). The blocks take no
variables, so every value is a literal. ``tofu validate`` checks neither file.

``StateBackend`` checks itself, so a caller that skips ``app/state_backend.py`` cannot
point the state at another account, a key outside the alphabet of names or a path out of
the project's prefix (plan-rv-security, D2). Errors never repeat a value (invariant 8).
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from infra.domain.naming.names import frozen_form
from infra.domain.render.hcl import literal
from infra.domain.render.template import render_template
from infra.domain.tenancy.ids import aws_partition

__all__ = ["STATE_BUCKET", "StateBackend", "state_files"]

# The names of S3 buckets without dots: the backend reaches its bucket by virtual-hosted
# HTTPS, whose certificate does not cover a name with dots.
STATE_BUCKET: Final = re.compile(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]")
_ACCOUNT: Final = re.compile(r"[0-9]{12}")


@dataclass(frozen=True)
class StateBackend:
    """The place of one state; ``app/state_backend.py`` reads the two names from the lock."""

    bucket: str
    key: str  # state_key
    key_alias: str  # the name of the KMS alias, without "alias/"
    account: str  # of the backend: the bucket and the key lie there
    region: str  # of the backend
    credentials_account: str  # of the credentials that run tofu: allowed_account_ids

    def __post_init__(self) -> None:
        texts = (self.bucket, self.key, self.key_alias, self.account, self.region)
        if not all(type(value) is str for value in (*texts, self.credentials_account)):
            problem = "every value must be text"
        elif not (
            _ACCOUNT.fullmatch(self.account) and _ACCOUNT.fullmatch(self.credentials_account)
        ):
            problem = "an account must be 12 digits"
        elif aws_partition(self.region) is None:
            problem = "the region must be one of AWS"
        elif not STATE_BUCKET.fullmatch(self.bucket):
            problem = "the bucket must be a name of an S3 bucket without dots"
        elif not frozen_form("base", self.key_alias):
            problem = "the alias of the key must be in the alphabet of names"
        elif self.key.startswith("/") or ".." in self.key.split("/"):
            problem = "the key must be a path inside the bucket, without '..'"
        else:
            return
        msg = f"the place of the state is wrong: {problem}"
        raise ValueError(msg)

    @property
    def key_arn(self) -> str:
        """The ARN of the alias in the backend's account: another account cannot use the
        bare name (ADR-006)."""
        partition = aws_partition(self.region)
        return f"arn:{partition}:kms:{self.region}:{self.account}:alias/{self.key_alias}"


def state_files(backend: StateBackend, templates: Mapping[str, str]) -> dict[str, str]:
    """The text of both files by name."""
    region, account = literal(backend.region), literal(backend.credentials_account)
    return {
        "backend.tf": render_template(
            templates,
            "backend.tf",
            {
                "bucket": literal(backend.bucket),
                "key": literal(backend.key),
                "region": region,
                "account": account,
            },
        ),
        "encryption.tf": render_template(
            templates,
            "encryption.tf",
            {"key_arn": literal(backend.key_arn), "region": region, "account": account},
        ),
    }
