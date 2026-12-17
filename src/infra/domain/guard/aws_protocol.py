"""Request and answer of the guard's subprocess (plan Z1.2.4, D15, S4, V5).

Types only; ``infra.adapters.aws.protocol`` serializes them. The answer is untrusted data
(invariant 9): every model forbids extra fields, and the answer never carries credentials
(only a 4-character key prefix), the session name or the text of an exception.
"""

from typing import Annotated, Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, JsonValue, model_validator

from infra.domain.guard.aws_errors import ErrorKind, Step
from infra.domain.tenancy.ids import AwsAccountId, AwsRegion

PROFILE: Literal["infra"] = "infra"
DEFAULT_PROCESS_TIMEOUT = 30.0

# IAM's alphabets for the role facts of the answer (untrusted data, impl-rv Z1.2.4c r1, 3):
# no control characters reach GuardData or the decision log, and an empty RoleId never
# equals an empty prefix. Path: "/" or "/.../" of printable ASCII, at most 512 characters.
RoleName = Annotated[str, Field(pattern=r"^[A-Za-z0-9_+=,.@-]{1,64}$")]
RoleId = Annotated[str, Field(pattern=r"^[A-Z0-9]{1,128}$")]
RolePath = Annotated[str, Field(max_length=512, pattern=r"^(/|/[!-~]+/)$")]

# section -> key -> value, as botocore's full_config gives them (V5).
Sections = dict[str, dict[str, str]]
ExpectedSections = dict[Literal["profiles", "sso_sessions"], Sections]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class IdentityRequest(_Model):
    """What the parent asks; written to request.json next to the generated config.

    ``stage_*``, ``mode`` and ``bootstrap_*`` are read by the subprocess from Z1.2.4c on
    (the gate before GetRole); the protocol is complete from Z1.2.4b on.
    """

    profile: Literal["infra"] = PROFILE
    region: AwsRegion
    stage_account: AwsAccountId
    stage_partition: str = Field(pattern=r"^aws(-[a-z]+)*$")
    mode: Literal["plan", "human-bootstrap"] = "plan"
    bootstrap_role_names: tuple[str, ...] = ()
    bootstrap_permission_sets: tuple[str, ...] = ()
    expected_sections: ExpectedSections
    process_timeout_s: float = Field(default=DEFAULT_PROCESS_TIMEOUT, gt=0, le=30)


class CredentialInfo(_Model):
    access_key_prefix: Annotated[str, Field(pattern=r"^[A-Z0-9]{4}$")]
    method: str = Field(pattern=r"^[a-z][a-z0-9-]{0,39}$")
    expiry: AwareDatetime | None = None


class CallerIdentity(_Model):
    account: AwsAccountId
    partition: str = Field(pattern=r"^aws(-[a-z]+)*$")
    kind: Literal["assumed-role", "user", "root", "other"]
    role_name: RoleName | None = None
    role_id_prefix: RoleId | None = None
    response_time: AwareDatetime | None = None


class RoleInfo(_Model):
    path: RolePath
    role_id: RoleId
    name: RoleName
    trust_policy: dict[str, JsonValue]


class IdentityFacts(_Model):
    """The answer: facts, or an error as a pair step x kind (D28), never both kinds alone."""

    credentials: CredentialInfo | None = None
    caller: CallerIdentity | None = None
    role: RoleInfo | None = None
    role_skipped: bool = False
    error_step: Step | None = None
    error: ErrorKind | None = None

    @model_validator(mode="after")
    def _pair(self) -> Self:
        if (self.error_step is None) != (self.error is None):
            msg = "error_step and error go together"
            raise ValueError(msg)
        return self
