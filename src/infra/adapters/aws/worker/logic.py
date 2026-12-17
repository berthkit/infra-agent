"""The guard's subprocess: botocore with the generated configuration (plan Z1.2.4, D15).

The only module of infra that imports botocore (the ``botocore-worker-only`` contract and
B43). It runs with ``AWS_STAGE_ENV`` and the generated files, so variables and keys outside
the allow-lists never reach it (H8). On top of that:

- the data loader reads only the models inside botocore (``~/.aws/models`` would still work
  from the home directory, N2);
- the session's credential chain keeps only the providers whose ``METHOD`` is on the list
  of D8 (``assume-role``, ``sso``, ``custom-process``), without naming the others, so a
  provider added in a new botocore drops out as well (S3); the chain is then asserted;
- the source profiles of ``assume-role`` get their providers from a builder with the same
  list (R10), and every ``credential_process`` helper, also in the chain, runs through
  ``GuardedPopen``: closed stdin, stderr discarded, stdout read up to 1 MiB, a 30-second
  limit after which the helper is killed and the answer is ``process-timeout`` at once,
  without waiting for pipes its children hold (V3), and a check of its result before
  botocore sees it (``Version`` 1, the shape of ``AccessKeyId``, an ``Expiration`` with a
  time zone and in the future, V9);
- before any provider runs, ``session.full_config`` must equal the sections, keys and
  values the generator wrote (S1, V5);
- clients get ``proxies={}`` (the system proxy, N5), fixed timeouts and retries (Q5).

The steps (D14 pkt 2, Z1.2.4c): ``credentials`` (method, a 4-character key prefix and the
expiry from ``_expiry_time``), ``caller`` (``GetCallerIdentity`` in the stage's region, with
the ``Date`` of the answer; the session ARN is cut to ``assumed-role/<role>``, F47) and
``role`` (``iam:GetRole``), which runs only when ``identity_gate`` lets it (T1): never in an
account or partition other than the stage's, never for a role the mode does not allow
(``role_skipped``). An error is a pair step x kind from fixed lists (D28), never its text.
"""

import contextlib
import datetime
import email.utils
import json
import re
import subprocess
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import IO, Any, Final, Literal

import botocore.exceptions
import botocore.session
import pydantic
from botocore.config import Config
from botocore.credentials import (
    AssumeRoleProvider,
    CanonicalNameCredentialSourcer,
    CredentialProvider,
    ProcessProvider,
    ProfileProviderBuilder,
)
from botocore.loaders import Loader

from infra.adapters.aws.protocol import decode_worker_request, encode_facts, encode_log_answer
from infra.domain.guard.aws_errors import ErrorKind, Step
from infra.domain.guard.aws_log_protocol import LogRequest
from infra.domain.guard.aws_protocol import (
    CallerIdentity,
    CredentialInfo,
    ExpectedSections,
    IdentityFacts,
    IdentityRequest,
    RoleInfo,
)
from infra.domain.guard.aws_rules import identity_gate

ALLOWED_METHODS: Final = ("assume-role", "sso", "custom-process")
CLIENT_CONFIG: Final = Config(
    proxies={},
    connect_timeout=10,
    read_timeout=30,
    retries={"mode": "standard", "total_max_attempts": 3},
)
_TOP_LEVEL: Final = frozenset({"profiles", "services", "sso_sessions"})
# The helper's stdout: one JSON object of credentials; more is not a helper (impl-rv r1).
HELPER_OUTPUT_LIMIT: Final = 1 << 20
_CHUNK: Final = 1 << 16
_POLL: Final = 0.05
# The first four characters become CredentialInfo.access_key_prefix; the rest is IAM's
# AccessKeyIdType ([\w]+, ASCII).
_ACCESS_KEY_ID: Final = re.compile(r"[A-Z0-9]{4}[A-Za-z0-9_]*", re.ASCII)

Clock = Callable[[], datetime.datetime]
Popen = Callable[..., "subprocess.Popen[bytes]"]


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


class WorkerError(Exception):
    """An expected failure with its kind from the fixed list (D28); never its text."""

    def __init__(self, kind: ErrorKind) -> None:
        super().__init__(kind)
        self.kind: ErrorKind = kind


class _Finished:
    """What botocore's ProcessProvider expects of a Popen: a checked, finished helper."""

    returncode = 0

    def __init__(self, stdout: bytes) -> None:
        self._stdout = stdout

    def communicate(self) -> tuple[bytes, bytes]:
        return self._stdout, b""


def check_helper_output(stdout: bytes, now: datetime.datetime) -> None:
    """The helper's JSON before botocore reads it: ``process-failed`` or
    ``credentials-expired`` instead of a ``TypeError`` or ``RuntimeError`` (S4, V9, R16)."""
    try:
        parsed = json.loads(stdout.decode("utf-8"))
    except UnicodeDecodeError, ValueError, RecursionError:
        # RecursionError: deeply nested JSON within the 1 MiB limit (impl-rv Z1.2.4b r2, 2).
        raise WorkerError("process-failed") from None
    if not isinstance(parsed, dict):
        raise WorkerError("process-failed")
    version = parsed.get("Version")
    if type(version) is not int or version != 1:
        raise WorkerError("process-failed")
    for key in ("AccessKeyId", "SecretAccessKey"):
        if not isinstance(parsed.get(key), str) or not parsed[key]:
            raise WorkerError("process-failed")
    if not _ACCESS_KEY_ID.fullmatch(parsed["AccessKeyId"]):
        raise WorkerError("process-failed")
    if not isinstance(parsed.get("SessionToken", ""), str):
        raise WorkerError("process-failed")
    expiration = parsed.get("Expiration")
    if expiration is None:
        return
    if not isinstance(expiration, str):
        raise WorkerError("process-failed")
    try:
        when = datetime.datetime.fromisoformat(expiration)
    except ValueError:
        raise WorkerError("process-failed") from None
    if when.tzinfo is None or when.utcoffset() is None:
        raise WorkerError("process-failed")
    if when <= now:
        raise WorkerError("credentials-expired")


class _StdoutReader(threading.Thread):
    """Read the helper's stdout up to ``HELPER_OUTPUT_LIMIT`` + 1 bytes, then close it.

    Only this thread touches the pipe: on Windows a ``close`` from another thread would
    wait for its read, that is for the helper's children (V3). A daemon, so a child of the
    helper that holds the pipe does not keep the subprocess alive; the runner kills that
    child with the subprocess (R17).
    """

    def __init__(self, pipe: IO[bytes]) -> None:
        super().__init__(name="credential-process-stdout", daemon=True)
        self._pipe = pipe
        self.data = bytearray()
        self.over = threading.Event()

    def run(self) -> None:
        try:
            with contextlib.suppress(OSError, ValueError):
                while chunk := self._pipe.read1(_CHUNK):  # type: ignore[attr-defined]
                    self.data += chunk
                    if len(self.data) > HELPER_OUTPUT_LIMIT:
                        self.over.set()
                        return
        finally:
            with contextlib.suppress(OSError):
                self._pipe.close()


def _stop(process: subprocess.Popen[bytes]) -> None:
    """Kill the helper and reap it, without waiting for its stdout: a child of the helper
    may still hold it open (V3); the reader closes it at end of file."""
    process.kill()
    process.wait()


class GuardedPopen:
    """Runs a credential_process helper for botocore (Q3, V3, V9).

    stdin is closed and stderr discarded (never part of a message). After ``timeout``
    seconds the helper is killed and ``process-timeout`` is raised at once; more than
    ``HELPER_OUTPUT_LIMIT`` bytes on stdout kill it as ``process-failed``. Its children
    stay in the subprocess's process group or job object, which the runner kills when the
    subprocess ends (R17, B42).
    """

    def __init__(self, timeout: float, clock: Clock = utc_now, popen: Popen | None = None) -> None:
        self._timeout = timeout
        self._clock = clock
        self._popen: Popen = popen or subprocess.Popen
        self.calls = 0

    def __call__(
        self, args: Sequence[str], stdout: object = None, stderr: object = None
    ) -> _Finished:
        self.calls += 1
        try:
            process = self._popen(
                list(args),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            raise WorkerError("process-failed") from None
        if process.stdout is None:  # set by stdout=PIPE
            _stop(process)
            raise WorkerError("process-failed")
        reader = _StdoutReader(process.stdout)
        reader.start()
        deadline = time.monotonic() + self._timeout
        while True:
            try:
                process.wait(timeout=max(0.0, min(_POLL, deadline - time.monotonic())))
                break
            except subprocess.TimeoutExpired:
                if reader.over.is_set():
                    _stop(process)
                    raise WorkerError("process-failed") from None
                if time.monotonic() >= deadline:
                    _stop(process)
                    raise WorkerError("process-timeout") from None
        # The helper ended; its stdout ends with it unless a child of it still holds the
        # pipe, which counts against the same limit (as communicate did).
        reader.join(max(0.0, deadline - time.monotonic()))
        if reader.is_alive():
            raise WorkerError("process-timeout")
        if reader.over.is_set() or process.returncode != 0:
            raise WorkerError("process-failed")
        out = bytes(reader.data)
        check_helper_output(out, self._clock())
        return _Finished(out)


def replace_private(provider: object, name: str, value: object) -> None:
    """Replace a private attribute of a botocore provider that must exist (D-F6).

    Setting an attribute botocore no longer has would silently leave the original in use
    (an unguarded helper), so a missing one stops the subprocess (``GUARD-WORKER-001``).
    """
    if not hasattr(provider, name):
        msg = f"botocore changed: {type(provider).__name__} has no {name}"
        raise RuntimeError(msg)
    setattr(provider, name, value)


class GuardedProviderBuilder(ProfileProviderBuilder):
    """Providers of a ``source_profile``: only the methods of D8, the helper guarded (R10)."""

    def __init__(self, session: Any, popen: GuardedPopen, region_name: str | None) -> None:
        super().__init__(session, cache={}, region_name=region_name)
        self._guarded_popen = popen

    def providers(self, profile_name: str, disable_env_vars: bool = False) -> list[Any]:
        kept = [
            provider
            for provider in super().providers(profile_name, disable_env_vars)
            if getattr(provider, "METHOD", None) in ALLOWED_METHODS
        ]
        for provider in kept:
            if isinstance(provider, ProcessProvider):
                # Bound in ProcessProvider.__init__; D-F6: replaced on the instance.
                replace_private(provider, "_popen", self._guarded_popen)
        return kept


def build_session(request: IdentityRequest) -> Any:
    """A botocore session on the profile ``infra`` with the guards of D15."""
    session = botocore.session.Session(profile=request.profile)
    session.set_config_variable("region", request.region)
    loader = Loader(
        extra_search_paths=[Loader.BUILTIN_DATA_PATH], include_default_search_paths=False
    )
    session.register_component("data_loader", loader)
    session.set_default_client_config(CLIENT_CONFIG)
    return session


def check_config(session: Any, expected: ExpectedSections) -> None:
    """``full_config`` equals what the generator wrote, values included (S1, V5)."""
    try:
        full = session.full_config
    except botocore.exceptions.BotoCoreError:
        raise WorkerError("config-mismatch") from None
    if set(full) != _TOP_LEVEL or full.get("services") != {}:
        raise WorkerError("config-mismatch")
    for name in ("profiles", "sso_sessions"):
        if full.get(name) != dict(expected.get(name, {})):
            raise WorkerError("config-mismatch")


def guard_chain(session: Any, popen: GuardedPopen, region: str) -> list[str]:
    """Keep the allowed providers of the session's chain and guard the helper (S3)."""
    resolver = session.get_component("credential_provider")
    kept: list[CredentialProvider] = [
        provider
        for provider in resolver.providers
        if getattr(provider, "METHOD", None) in ALLOWED_METHODS
    ]
    for provider in kept:
        # Private attributes of botocore 1.43.127 (D-F6); the contract test pins the chain.
        if isinstance(provider, ProcessProvider):
            replace_private(provider, "_popen", popen)
        if isinstance(provider, AssumeRoleProvider):
            builder = GuardedProviderBuilder(session, popen, region)
            replace_private(provider, "_profile_provider_builder", builder)
            # credential_source is blocked by the generator; no named source either.
            replace_private(provider, "_credential_sourcer", CanonicalNameCredentialSourcer([]))
    resolver.providers = kept
    methods = [str(provider.METHOD) for provider in kept]
    if methods != list(ALLOWED_METHODS):
        msg = f"unexpected credential chain: {methods}"
        raise RuntimeError(msg)
    return methods


_SSO_TOKEN_ERRORS: Final = (
    botocore.exceptions.SSOTokenLoadError,
    botocore.exceptions.UnauthorizedSSOTokenError,
    botocore.exceptions.TokenRetrievalError,
)


# Error codes (D-F7 in the plan). STS: ExpiredTokenException and UnrecognizedClientException
# are common errors of the STS API reference; the botocore 1.43.127 model lists
# ExpiredTokenException and RegionDisabledException for AssumeRole, whose page names them
# ExpiredToken and RegionDisabled; InvalidClientTokenId answers an unknown key. A refused
# AssumeRole is "access denied" (AssumeRole page). SSO portal: botocore turns
# UnauthorizedException into UnauthorizedSSOTokenError; ForbiddenException (not in the model),
# AccessDeniedException (common errors) and ResourceNotFoundException refuse the role.
_EXPIRED: Final = frozenset({"ExpiredToken", "ExpiredTokenException"})
_REJECTED: Final = frozenset(
    {
        "InvalidClientTokenId",
        "UnrecognizedClientException",
        "RegionDisabled",
        "RegionDisabledException",
    }
)
_ROLE_DENIED: Final = frozenset({"AccessDenied", "AccessDeniedException"})
_SSO_DENIED: Final = frozenset(
    {"ForbiddenException", "AccessDeniedException", "ResourceNotFoundException"}
)
_GET_ROLE: Final[dict[str, ErrorKind]] = {
    "AccessDenied": "access-denied",
    "AccessDeniedException": "access-denied",
    "NoSuchEntity": "no-such-role",
}
# RefreshableCredentials, when refreshed credentials are still expired (R16).
_STILL_EXPIRED: Final = (
    "Credentials were refreshed, but the refreshed credentials are still expired."
)
_ARN: Final = re.compile(
    r"arn:(?P<partition>aws(?:-[a-z]+)*):(?P<service>sts|iam)::(?P<account>[0-9]{12}):"
    r"(?P<resource>[!-~]+)"
)
_ROLE_NAME: Final = re.compile(r"[A-Za-z0-9_+=,.@-]{1,64}")
_ROLE_ID: Final = re.compile(r"[A-Z0-9]{1,128}")


class StepError(Exception):
    """A failure of one step as its pair (D28)."""

    def __init__(self, step: Step, kind: ErrorKind) -> None:
        super().__init__(step, kind)
        self.step: Step = step
        self.kind: ErrorKind = kind


def classify(error: Exception, step: Step) -> ErrorKind | None:
    """The kind of an exception in ``step``; ``None`` for one the guard does not know,
    which then ends the subprocess with an error (``GUARD-WORKER-001``)."""
    if isinstance(error, WorkerError):
        return error.kind
    if isinstance(error, botocore.exceptions.SSLError):
        return "tls-verify"
    if isinstance(error, botocore.exceptions.ConnectionError | botocore.exceptions.HTTPClientError):
        return "network"
    if isinstance(error, botocore.exceptions.UnauthorizedSSOTokenError) and isinstance(
        error.__context__, botocore.exceptions.ClientError
    ):
        # botocore raises it in the except of GetRoleCredentials' UnauthorizedException;
        # without that context it is a cached token that has expired (no request).
        return "sso-token-rejected"
    if isinstance(error, _SSO_TOKEN_ERRORS):
        return "sso-token-missing"
    if isinstance(error, RuntimeError) and str(error) == _STILL_EXPIRED:
        return "credentials-expired"
    if not isinstance(error, botocore.exceptions.ClientError):
        return None
    code = str(error.response.get("Error", {}).get("Code", ""))
    if code in _EXPIRED:
        # Also from GetRole: the session ended between the steps (impl-rv Z1.2.4c r1, 4b),
        # which is not a matter of the role's permissions.
        return "credentials-expired"
    if step == "role":
        return _GET_ROLE.get(code, "service-error")
    if code in _REJECTED:
        return "auth-rejected"
    operation = error.operation_name
    if step == "credentials" and operation == "AssumeRole" and code in _ROLE_DENIED:
        return "assume-role-denied"
    if step == "credentials" and operation == "GetRoleCredentials" and code in _SSO_DENIED:
        return "sso-assignment-denied"
    return "service-error"


_CREDENTIAL_SOURCE_KINDS: Final[frozenset[ErrorKind]] = frozenset(
    {"sso-token-missing", "sso-token-rejected"}
)


@contextlib.contextmanager
def _step(step: Step) -> Iterator[None]:
    """Turn a known failure into ``StepError``. A failure of the credentials' source (the
    helper's own ``WorkerError``, a missing or rejected SSO token) belongs to the credentials
    step, also when botocore refreshes the credentials in a later step (impl-rv Z1.2.4c r1, 4a)."""
    try:
        yield
    except WorkerError as error:
        raise StepError("credentials", error.kind) from None
    except Exception as error:
        kind = classify(error, step)
        if kind is None:
            raise
        raise StepError("credentials" if kind in _CREDENTIAL_SOURCE_KINDS else step, kind) from None


def _expiry(credentials: Any) -> datetime.datetime | None:
    """``_expiry_time`` of refreshable credentials (private, F29; the contract test pins it)."""
    expiry = getattr(credentials, "_expiry_time", None)
    if not isinstance(expiry, datetime.datetime) or expiry.utcoffset() is None:
        return None
    return expiry.astimezone(datetime.UTC)


def credentials_step(session: Any) -> CredentialInfo:
    """Load the credentials: the method, the first 4 characters of the key and the expiry."""
    with _step("credentials"):
        credentials = session.get_credentials()
        if credentials is None:
            raise WorkerError("no-credentials")
        frozen = credentials.get_frozen_credentials()
    return CredentialInfo(
        access_key_prefix=frozen.access_key[:4],
        method=credentials.method,
        expiry=_expiry(credentials),
    )


def _response_time(response: dict[str, Any]) -> datetime.datetime | None:
    """The ``Date`` header of the answer; ``None`` without one, never the local clock (H6)."""
    metadata = response.get("ResponseMetadata")
    headers = metadata.get("HTTPHeaders") if isinstance(metadata, dict) else None
    value = headers.get("date") if isinstance(headers, dict) else None
    if not isinstance(value, str):
        return None
    try:
        when = email.utils.parsedate_to_datetime(value)
    except TypeError, ValueError, IndexError:
        return None
    if when.utcoffset() is None:
        return None
    return when.astimezone(datetime.UTC)


def caller_identity(response: dict[str, Any]) -> CallerIdentity:
    """The answer of GetCallerIdentity without the session name (U12, F47)."""
    match = _ARN.fullmatch(str(response.get("Arn", "")))
    account = str(response.get("Account", ""))
    if match is None or match.group("account") != account:
        raise StepError("caller", "service-error")
    service, resource = match.group("service"), match.group("resource")
    kind: Literal["assumed-role", "user", "root", "other"] = "other"
    role_name: str | None = None
    role_id: str | None = None
    if service == "sts" and resource.startswith("assumed-role/"):
        parts = resource.split("/")
        user_id = str(response.get("UserId", "")).split(":", 1)[0]
        if len(parts) == 3 and _ROLE_NAME.fullmatch(parts[1]):
            kind, role_name = "assumed-role", parts[1]
            role_id = user_id if _ROLE_ID.fullmatch(user_id) else None
    elif service == "iam" and resource == "root":
        kind = "root"
    elif service == "iam" and resource.startswith("user/"):
        kind = "user"
    return CallerIdentity(
        account=account,
        partition=match.group("partition"),
        kind=kind,
        role_name=role_name,
        role_id_prefix=role_id,
        response_time=_response_time(response),
    )


def caller_step(session: Any, region: str) -> CallerIdentity:
    """GetCallerIdentity in the stage's region (D5)."""
    with _step("caller"):
        client = session.create_client("sts", region_name=region)
        response = client.get_caller_identity()
    return caller_identity(response)


def trust_policy(document: object) -> dict[str, Any]:
    """The trust policy as plain JSON: botocore decodes it, a string is URL-encoded JSON.
    Anything else is an empty policy, which the MFA rule refuses (fail-closed, U5)."""
    if isinstance(document, str):
        try:
            document = json.loads(urllib.parse.unquote(document))
        except ValueError, RecursionError:
            return {}
    try:
        plain = json.loads(json.dumps(document))
    except TypeError, ValueError, RecursionError:
        return {}
    return plain if isinstance(plain, dict) else {}


def role_step(session: Any, region: str, role_name: str) -> RoleInfo:
    """iam:GetRole of the session's role, only after ``identity_gate`` (D5, D14 2b)."""
    with _step("role"):
        client = session.create_client("iam", region_name=region)
        role = client.get_role(RoleName=role_name)["Role"]
    try:
        return RoleInfo(
            path=str(role.get("Path", "")),
            role_id=str(role.get("RoleId", "")),
            name=str(role.get("RoleName", "")),
            trust_policy=trust_policy(role.get("AssumeRolePolicyDocument")),
        )
    except pydantic.ValidationError:
        # A path, name or id outside IAM's alphabets (impl-rv Z1.2.4c r1, 3).
        raise StepError("role", "service-error") from None


class Identity:
    """The session and what its first two steps found, kept step by step so that an error
    of a later step still reports the earlier facts. Shared with the log mode (Z1.11.7b)."""

    def __init__(self) -> None:
        self.session: Any = None
        self.credentials: CredentialInfo | None = None
        self.caller: CallerIdentity | None = None


def identity_steps(
    request: IdentityRequest, found: Identity, clock: Clock = utc_now, popen: Popen | None = None
) -> CallerIdentity:
    """The guarded session, the credentials and the caller (D14 pkt 2); raises StepError."""
    guarded = GuardedPopen(request.process_timeout_s, clock, popen)
    found.session = build_session(request)
    with _step("credentials"):
        check_config(found.session, request.expected_sections)
        guard_chain(found.session, guarded, request.region)
    found.credentials = credentials_step(found.session)
    found.caller = caller_step(found.session, request.region)
    return found.caller


def run(
    request: IdentityRequest, clock: Clock = utc_now, popen: Popen | None = None
) -> IdentityFacts:
    """The subprocess's work: credentials, caller and, after the gate, the role (D14 pkt 2)."""
    found = Identity()
    try:
        caller = identity_steps(request, found, clock, popen)
        info = found.credentials
        if caller.role_name is None or not identity_gate(caller, request):
            return IdentityFacts(credentials=info, caller=caller, role_skipped=True)
        role = role_step(found.session, request.region, caller.role_name)
    except StepError as error:
        return IdentityFacts(
            credentials=found.credentials,
            caller=found.caller,
            error_step=error.step,
            error=error.kind,
        )
    return IdentityFacts(credentials=info, caller=caller, role=role)


def main(argv: Sequence[str], out: IO[bytes]) -> int:
    """``python -I -m infra.adapters.aws.worker <request.json>``: one JSON answer on stdout.

    The request's ``kind`` picks the mode (D15): the guard's identity check, or one operation
    on the decision log next to the request (Z1.11.7b)."""
    if len(argv) != 1:
        return 2
    path = Path(argv[0])
    request = decode_worker_request(path.read_bytes())
    if isinstance(request, LogRequest):
        # Imported here: the log mode builds on this module.
        from infra.adapters.aws.worker.log import run_log

        out.write(encode_log_answer(run_log(request, path.parent)))
    else:
        out.write(encode_facts(run(request)))
    out.flush()
    return 0
