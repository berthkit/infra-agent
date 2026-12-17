"""The AWS guard (plan Z1.2.4, D14; Z1.2.4b and Z1.2.4c).

``offline_aws_check`` is the offline phase: it runs in the CLI's process, without network,
subprocess or writes: the stage from the context, the rules on infra's environment, then
the user's files and the generator, and on the generated configuration the account and
partition of the profile. Every finding is returned at once. It takes the read-only port
``AwsUserFiles`` and nothing that could write the generated directory, start the
subprocess or hand out an environment for tofu, so a block there starts nothing (B18).

``guard_aws`` is the whole guard: the offline phase, then (only without a stopping finding)
the generated directory, the identity phase in the subprocess and the rules D5-D8 on its
facts. It is the only place that hands out the environment of tofu (``tool_env``), and only
when ``tool_env_allowed`` says so (S8): no ``error``, no ``blocked``, and no approval other
than the bootstrap exception's, which the caller asks for before tofu (Z1.5.8). The same
expression gives the decision log's ``WorkerAccess`` (plan Z1.11.7g, D3): the generated
directory, the guard's request and the ``RoleId`` of its facts; without that ``RoleId``
(impossible when the gate passes, F8) neither is handed out.
``check_aws_account`` gives the result alone (tests, ``tests/sandbox/guard_probe.py``).

``backend`` of ``offline_aws_check`` and ``guard_aws`` is the backend account of a Scaleway
stage; only ``ScalewayAccountGuard`` passes it (plan Z1.2.5a, D12, W-R18). Without it the
stage comes from the context, and an environment without an aws block stays
``GUARD-CONTEXT-001``. The same guard runs the offline phase once, with the stage's TLS
lists (``tls``), and hands its result to ``guard_aws`` together with ``backend``
(``offline``); a result that does not fit is ``GUARD-ENFORCE-001`` (plan Z1.2.5j, J1, J2,
J12). The AWS path passes neither and works as before.

``run_guarded`` is the use case of a cloud command (plan Z1.2.6, D2-D6; plan Z1.2.5a, D1):
the account guard of the stage's platform (``stage_platform``) in the plan mode, then the
second gate ``body_gate`` (no stopping finding and tofu's environment, else no body), and
the body inside the ``with`` block, while the generated directory lives. A platform without
a guard is ``GUARD-ENFORCE-001``. The body gets the same ``Tenancy`` object the guard
checked. The command line's ``cloud_command`` and later the MCP tools (M3.8) compose it;
neither adds rules. ``AwsAccountGuard`` is ``guard_aws`` behind the port; it refuses a stage
of another platform, so a wrong composition never skips the Scaleway guard.
"""

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass

from infra.domain.catalog.models import Platform
from infra.domain.context import Context
from infra.domain.guard.aws_env import (
    AWS_TLS,
    AwsStage,
    TlsVariables,
    env_findings,
    stage_of,
)
from infra.domain.guard.aws_ini import parse_aws_ini
from infra.domain.guard.aws_isolation import (
    OfflineCheck,
    isolate_profile,
    profile_account_findings,
)
from infra.domain.guard.aws_rules import (
    BootstrapException,
    GuardData,
    GuardResult,
    bootstrap_finding,
    identity_request,
    identity_result,
    tool_env_allowed,
)
from infra.domain.guard.enforce import STOPPING, body_gate, enforce_finding
from infra.domain.guard.platform import stage_platform
from infra.domain.guard.scw_profile import ScwGuardData
from infra.domain.results import Blocked, Failed, Finding, LeftBehind
from infra.domain.tenancy.check import Tenancy
from infra.ports.account_guard import AccountGuard, GuardOutcome
from infra.ports.aws_identity import (
    AwsConfigStore,
    AwsIdentitySource,
    AwsUserFiles,
    ToolEnv,
    WorkerAccess,
)

# Without a home directory or a profile the files cannot be found or chosen.
_NO_FILES = frozenset({"GUARD-ENV-003", "GUARD-PROFILE-001"})


def _stops(findings: Iterable[Finding]) -> bool:
    return any(finding.severity in STOPPING for finding in findings)


def offline_aws_check(
    context: Context,
    tenancy: Tenancy | None,
    environ: Mapping[str, str],
    files: AwsUserFiles,
    windows: bool,
    *,
    backend: AwsStage | None = None,
    tls: TlsVariables = AWS_TLS,
) -> OfflineCheck:
    """Every finding of the offline phase; ``isolated`` only when none of them stops."""
    stage = stage_of(context, tenancy) if backend is None else backend
    if isinstance(stage, Finding):
        return OfflineCheck(findings=(stage,), stage=None, isolated=None)
    found = env_findings(environ, context, stage, windows, tls=tls)
    profile = context.aws_profile
    if profile is None or any(finding.code in _NO_FILES for finding in found):
        return OfflineCheck(findings=tuple(found), stage=stage, isolated=None)
    user = files.read_user_files(environ)
    found.extend(user.findings)
    if user.findings:
        return OfflineCheck(findings=tuple(found), stage=stage, isolated=None)
    config = None if user.config is None else parse_aws_ini(user.config, "config")
    credentials = (
        None if user.credentials is None else parse_aws_ini(user.credentials, "credentials")
    )
    parse_findings = [
        *(config if isinstance(config, list) else []),
        *(credentials if isinstance(credentials, list) else []),
    ]
    if parse_findings or isinstance(config, list) or isinstance(credentials, list):
        found.extend(parse_findings)
        return OfflineCheck(findings=tuple(found), stage=stage, isolated=None)
    isolated = isolate_profile(config, credentials, profile.name, stage, windows)
    if isinstance(isolated, list):
        found.extend(isolated)
        return OfflineCheck(findings=tuple(found), stage=stage, isolated=None)
    found.extend(profile_account_findings(isolated, stage))
    if _stops(found):
        return OfflineCheck(findings=tuple(found), stage=stage, isolated=None)
    return OfflineCheck(findings=tuple(found), stage=stage, isolated=isolated)


@dataclass(frozen=True)
class GuardedAws:
    """The guard's result and, only when it allows tofu, tofu's environment (D3, S8) and the
    decision log's access to the same configuration (plan Z1.11.7g, D3): both or neither.

    ``cleanup_findings`` is filled when the ``with`` block of ``guard_aws`` ends (the
    generated directory is removed then, D17); read it after the block (V4 (2)).
    """

    result: GuardResult
    tool_env: ToolEnv | None
    cleanup_findings: Sequence[Finding]
    worker: WorkerAccess | None = None

    def __post_init__(self) -> None:
        if (self.tool_env is None) != (self.worker is None):
            msg = "tofu's environment and the decision log's access go together: both or neither"
            raise ValueError(msg)


def _sorted(findings: Sequence[Finding]) -> tuple[Finding, ...]:
    return tuple(sorted(dict.fromkeys(findings), key=Finding.sort_key))


@contextmanager
def guard_aws(
    context: Context,
    tenancy: Tenancy | None,
    environ: Mapping[str, str],
    files: AwsUserFiles,
    store: AwsConfigStore,
    source: AwsIdentitySource,
    bootstrap: BootstrapException | None = None,
    *,
    windows: bool,
    backend: AwsStage | None = None,
    offline: OfflineCheck | None = None,
) -> Iterator[GuardedAws]:
    """The AWS guard of one command (D14). The generated directory lives until the ``with``
    block ends, so tofu in the block reads the same files the subprocess read (D17).

    ``backend`` and ``offline`` come together or not at all (plan Z1.2.5j, J1, J12): the
    offline phase the Scaleway guard ran once on the backend account. A result of another
    stage, or one passed without the other, is ``GUARD-ENFORCE-001``; a stopping finding in
    it starts nothing, as B18c."""
    profile = None if context.aws_profile is None else context.aws_profile.name
    mode = [] if bootstrap is None else [bootstrap_finding()]
    if (backend is None) != (offline is None) or (
        offline is not None and (offline.stage != backend or tenancy is None)
    ):
        # J12: an assembly error in infra; nothing starts.
        result = GuardResult(_sorted([enforce_finding(), *mode]), GuardData(profile=profile))
        yield GuardedAws(result, None, ())
        return
    if offline is None:
        offline = offline_aws_check(context, tenancy, environ, files, windows)
    if (
        offline.isolated is None
        or offline.stage is None
        or tenancy is None
        or _stops(offline.findings)
    ):
        # B18c: a finding of the offline phase starts nothing.
        result = GuardResult(_sorted([*offline.findings, *mode]), GuardData(profile=profile))
        yield GuardedAws(result, None, ())
        return
    stage, isolated = offline.stage, offline.isolated
    with store.materialize(isolated) as materialized:
        request = identity_request(stage, isolated, bootstrap)
        facts = source.probe(materialized.paths, request)
        role_id: str | None = None
        if isinstance(facts, Finding):
            # V4 (1): a failure of the subprocess itself ends the guard with its finding.
            findings = [*offline.findings, facts, *mode]
            result = GuardResult(_sorted(findings), GuardData(profile=profile))
        else:
            identity = identity_result(facts, stage, tenancy, bootstrap, profile)
            result = GuardResult(_sorted([*offline.findings, *identity.findings]), identity.data)
            role_id = None if facts.caller is None else facts.caller.role_id_prefix
        # One expression for tofu's environment and the log's access (plan Z1.11.7g, D3).
        tool_env, worker = (
            (store.tool_env(materialized.paths), WorkerAccess(materialized.paths, request, role_id))
            if tool_env_allowed(result.findings) and role_id is not None
            else (None, None)
        )
        yield GuardedAws(result, tool_env, materialized.cleanup_findings, worker)


def check_aws_account(
    context: Context,
    tenancy: Tenancy | None,
    environ: Mapping[str, str],
    files: AwsUserFiles,
    store: AwsConfigStore,
    source: AwsIdentitySource,
    bootstrap: BootstrapException | None = None,
    *,
    windows: bool,
) -> GuardResult:
    """``guard_aws`` without tofu's environment, with the warnings of the clean-up."""
    with guard_aws(
        context, tenancy, environ, files, store, source, bootstrap, windows=windows
    ) as guarded:
        result = guarded.result
    findings = [*result.findings, *guarded.cleanup_findings]
    return GuardResult(_sorted(findings), result.data)


# --- the use case of a cloud command (plan Z1.2.6) -------------------------------------------


@dataclass(frozen=True)
class AwsGuardPorts:
    """The ports of ``guard_aws``; the command line composes them (``cli/cloud.py``, D7)."""

    files: AwsUserFiles
    store: AwsConfigStore
    source: AwsIdentitySource


@dataclass(frozen=True)
class GuardedSession:
    """What the body of a cloud command gets; never without tofu's environment (D2) and the
    decision log's access (plan Z1.11.7g, D3).

    ``tenancy`` is the object the guard checked (D5), so the body cannot read another
    ``project.yaml`` than the one behind the guard's decision. ``scaleway`` is the EU
    identity of a Scaleway stage (``GuardOutcome.scaleway``; plan Z1.2.5h, D15), ``None`` on
    an AWS stage. The Scaleway guard hands out ``tool_env`` (the backend's plus the generated
    profile) and ``worker`` only without ``GUARD-INCOMPLETE-001``, so no body runs on a
    Scaleway stage before part f (plan Z1.2.5i, D1, D2).
    """

    context: Context
    tenancy: Tenancy
    guard: GuardData
    tool_env: ToolEnv
    worker: WorkerAccess
    scaleway: ScwGuardData | None


@dataclass(frozen=True)
class GuardedRun[T]:
    """The guard's findings, ``GUARD-ENFORCE-001`` and the clean-up warnings in canonical
    order, and the body's value when it ran."""

    findings: tuple[Finding, ...]
    ran: bool
    value: T | None = None


def merge_findings(*groups: Iterable[Finding]) -> tuple[Finding, ...]:
    """The groups in the given order, each finding once (its first place wins)."""
    return tuple(dict.fromkeys(finding for group in groups for finding in group))


def _passing(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    return tuple(finding for finding in findings if finding.severity not in STOPPING)


def _refused(context: Context, finding: Finding) -> GuardOutcome:
    profile = None if context.aws_profile is None else context.aws_profile.name
    return GuardOutcome((finding,), GuardData(profile=profile), None, None, None, ())


@dataclass(frozen=True)
class AwsAccountGuard:
    """``guard_aws`` behind the port ``AccountGuard`` (plan Z1.2.5a, D1), rules unchanged.

    A stage whose platform is not AWS ends with a stopping finding and nothing handed out
    (W-R18): the bootstrap stage of a project with ``identities.scaleway`` would otherwise
    pass here on the backend account.
    """

    ports: AwsGuardPorts

    @contextmanager
    def run(
        self,
        context: Context,
        tenancy: Tenancy | None,
        environ: Mapping[str, str],
        *,
        windows: bool,
    ) -> Iterator[GuardOutcome]:
        platform = stage_platform(context, tenancy)
        if platform != "aws":
            yield _refused(
                context, platform if isinstance(platform, Finding) else enforce_finding()
            )
            return
        ports = self.ports
        with guard_aws(
            context, tenancy, environ, ports.files, ports.store, ports.source, windows=windows
        ) as guarded:
            result = guarded.result
            yield GuardOutcome(
                result.findings,
                result.data,
                None,
                guarded.tool_env,
                guarded.worker,
                guarded.cleanup_findings,
            )


def run_guarded[T](
    context: Context,
    tenancy: Tenancy | None,
    environ: Mapping[str, str],
    guards: Mapping[Platform, AccountGuard],
    body: Callable[[GuardedSession], T],
    *,
    windows: bool,
) -> GuardedRun[T]:
    """The guard of the stage's platform in the plan mode, then the body only through
    ``body_gate`` (D2).

    ``Blocked`` and ``Failed`` from the body leave after the ``with`` block with their own
    findings and data plus the guard's warnings and the clean-up warnings (D6). Any other
    exception and Ctrl+C leave unchanged after a clean-up that worked, and as ``LeftBehind``
    with the warnings after one that failed: the directory may hold a secret (impl-rv Z1.2.5i
    r1, remark 1; replaces plan Z1.2.6, Z3).
    """
    platform = stage_platform(context, tenancy)
    if isinstance(platform, Finding):
        return GuardedRun((platform,), ran=False)
    guard = guards.get(platform)
    if guard is None:
        return GuardedRun((enforce_finding(),), ran=False)
    stopped: Blocked | Failed | None = None
    broken: Exception | KeyboardInterrupt | None = None
    value: T | None = None
    ran = False
    with guard.run(context, tenancy, environ, windows=windows) as outcome:
        found = outcome.findings
        tool_env = outcome.tool_env if tenancy is not None else None
        worker = outcome.worker
        gate = body_gate(found, has_tool_env=tool_env is not None and worker is not None)
        if gate.runs and tool_env is not None and worker is not None and tenancy is not None:
            ran = True
            try:
                session = GuardedSession(
                    context, tenancy, outcome.aws, tool_env, worker, outcome.scaleway
                )
                value = body(session)
            except (Blocked, Failed) as exc:
                stopped = exc
            except (Exception, KeyboardInterrupt) as exc:
                broken = exc
    if broken is not None:
        if outcome.cleanup_findings:
            raise LeftBehind(broken, *outcome.cleanup_findings) from broken
        raise broken
    findings = _sorted([*found, *gate.findings, *outcome.cleanup_findings])
    if isinstance(stopped, Blocked):
        raise Blocked(*merge_findings(_passing(findings), stopped.findings), data=stopped.data)
    if isinstance(stopped, Failed):
        raise Failed(*merge_findings(_passing(findings), stopped.findings))
    return GuardedRun(findings, ran, value)
