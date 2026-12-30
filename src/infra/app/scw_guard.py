"""The account guard of a Scaleway stage (plan Z1.2.5a, D1, D2, D12; ADR-029).

A Scaleway stage has two identities: the plan role of the project's backend account in AWS
(state and decision log, ADR-023) and the profile of the EU provider. The order:

1. the offline phases of the EU provider: the profile
   (``check_profile``, check ``scw-profile``; plan Z1.2.5k, K3), from the configuration file at
   the paths of ``config_paths``, ``config.yml`` only next to a missing ``config.yaml`` (K4);
   then the rules on infra's environment (``scw_env_findings``, check ``scw-env``; plan
   Z1.2.5j, J6, J7). Both run on every Scaleway stage, also when the backend account itself is
   missing (W-Q6);
2. the offline phase of the AWS guard on the backend account, read once
   (``offline_aws_check`` with ``backend`` and ``SCW_TLS``: one ``GUARD-TLS-001`` and one
   ``GUARD-TLS-002`` for the stage; J1, J2); every finding of all phases at once;
3. with a stopping finding in any, nothing else: no network, no subprocess (D12, W2);
4. otherwise ``guard_aws`` on the backend account with that offline result; its
   ``tool_env`` alone never leaves this guard, because it holds the backend's identity only,
   not the stage's (FA19);
5. inside that block the phases of ``ONLINE`` in its order, on the bootstrap stage those of
   ``BOOTSTRAP_ONLINE`` (below), with the profile's secret in ``X-Auth-Token``, when the
   profile passed and nothing so far stops; N1 does not count there (W-N5), or they could
   never run before part f. An exception of a phase leaves through the block of
   ``guard_aws``, so its files are removed (W-N6).
   One rule ends the list (plan Z1.2.5r, D1): a phase that may not start returns ``None``. The
   first lines of each phase say when it may, for these reasons:

   - the organization is read only after a key without any finding, a warning included: a key
     that is not the plan key could read somebody else's organization;
   - ``reader``, the holder of ``project.yaml`` whose key reads, must be known: without one the
     phase gives ``GUARD-IDENTITY-001``, so its check is never skipped in silence;
   - each of its lists is read also after a finding of the one before, so the user sees them
     all at once, unless that finding ends the reads (``ends_reads``);
   - a phase that did not run leaves no finding, so the text of tofu's profile needs the proof
     that the list came as far as the check of the alerts (``organization_read``) and that every
     creation of a key was read and compared with the active keys (``creations_checked``; plan
     Z1.2.5c), not only a result that stops nothing. A list read only in part is a finding, not
     a missing proof;
6. ``GUARD-INCOMPLETE-001`` while ``REQUIRED`` has a check outside ``DONE`` (N1);
7. only when the whole result, N1 included, lets tofu run and ``guard_aws`` handed out both
   ``tool_env`` and ``worker``: the profile in a file (``ScwConfigStore``) and the stage's
   ``tool_env`` (the backend's plus ``SCW_CONFIG_PATH`` and ``SCW_PROFILE``; D1) with the
   backend's ``worker``. A temporary directory not fit for a secret is ``GUARD-TEMP-001`` and
   neither (D9).

So until part f no file with the secret is ever written and nothing is handed out (D2). The
file's block is inside the block of ``guard_aws``: the directory with the secret goes first,
also when an exception leaves, and ``cleanup_findings`` has the warnings of both. ``run`` is
the only place in ``app/`` that calls ``ScwConfigStore`` and it never calls a port of the
backend's guard (B38c). Every stage gets both identities or no environment at all.

The bootstrap stage runs in one of two ways, and the bearer of the profile's key says in which
(``check_bootstrap_run``); no flag does. Only the first phase knows the difference, and
``scw_required`` says which checks each way makes:

- on the plan key: every later bootstrap, the same checks as on an environment;
- on the key of a bootstrap administrator: the first bootstrap, which creates the plan
  applications. It always has ``GUARD-BOOTSTRAP-001``, the approval AWS asks for in the same
  case; there the caller declares the exception, here the reads find it. The backend's part
  still runs with ``infra-plan``, so the bootstrap in AWS comes first. The file with the secret
  of the administrator needs, besides everything above, that finding in the result and the
  proof that no application exists (``no_application``); without one of them
  ``GUARD-ENFORCE-001``. No command asks for the approval yet, so ``body_gate`` stops every body.

``GuardOutcome.scaleway`` is the profile's ``ScwGuardData`` only when the
profile passed and no offline phase stopped (K5); its online fields describe the key, so they
are filled when the key's phase found nothing, also next to a finding of the organization
(D15, W-V7; plan Z1.2.5b, W-B13). The profile itself, with its secret, goes to
the phases and, as tofu's profile, to the store, never to ``GuardOutcome``.
"""

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from typing import Final

from infra.app import guard as aws_guard
from infra.app.guard import AwsGuardPorts
from infra.app.scw_events import online_key_creations
from infra.app.scw_organization import (
    online_audit_alerts,
    online_iam_keys_users,
    online_iam_policies,
    online_org_projects,
)
from infra.domain.context import Context
from infra.domain.guard.aws_env import backend_stage
from infra.domain.guard.aws_rules import (
    BOOTSTRAP,
    GuardData,
    bootstrap_finding,
    tool_env_allowed,
)
from infra.domain.guard.enforce import STOPPING, enforce_finding
from infra.domain.guard.platform import stage_platform
from infra.domain.guard.scw_env import SCW_TLS, config_paths, scw_env_findings
from infra.domain.guard.scw_events import AVAILABLE_NS, events_window
from infra.domain.guard.scw_identity import (
    ScwIdentityCheck,
    api_key_request,
    check_key_identity,
    not_plan_key,
    project_request,
    response_finding,
    stops_reads,
)
from infra.domain.guard.scw_keys import ListedKey
from infra.domain.guard.scw_lists import ReadCounter, ends_reads
from infra.domain.guard.scw_policies import Holder, reader_of
from infra.domain.guard.scw_profile import (
    IsolatedScwProfile,
    ScwGuardData,
    ScwProfileCheck,
    check_profile,
    choose_file,
    no_profile_finding,
)
from infra.domain.guard.scw_required import incomplete_finding
from infra.domain.guard.scw_tool_profile import ScwToolConfig, tool_config
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from infra.ports.account_guard import GuardOutcome
from infra.ports.scaleway import ScwApi, ScwConfigStore, ScwUserFiles


def _sorted(findings: list[Finding]) -> tuple[Finding, ...]:
    return tuple(sorted(dict.fromkeys(findings), key=Finding.sort_key))


def _stops(findings: list[Finding]) -> bool:
    return any(finding.severity in STOPPING for finding in findings)


def online_key_identity(
    api: ScwApi, profile: IsolatedScwProfile, tenancy: Tenancy, bootstrap: bool
) -> ScwIdentityCheck:
    """The ``profile-key-identity`` phase: both reads with the profile's secret, the second
    only when the first does not stop them (D13), then the rules of D9 and D14, on the bootstrap
    stage with ``bootstrap``."""
    key = api.get(api_key_request(profile.access_key), profile.secret_key)
    project = None
    if not stops_reads(key):
        project = api.get(project_request(profile.project_id), profile.secret_key)
    return check_key_identity(profile, tenancy, key, project, bootstrap=bootstrap)


def check_bootstrap_run(reader: Holder | None) -> tuple[Finding, ...]:
    """Check ``bootstrap-eu``: an administrator's key makes this the bootstrap exception."""
    if reader is None or not reader.issues_keys:
        return ()
    return (bootstrap_finding(),)


@dataclass(repr=False, eq=False)
class _Phases:
    """What the online phases share in one run; no ``repr`` and no ``==``, which pytest explains
    field by field, because ``key`` and ``config`` hold the profile's secret and later parts add
    fields (plan Z1.2.5r, D5)."""

    api: ScwApi
    tenancy: Tenancy
    key: IsolatedScwProfile
    scaleway: ScwGuardData | None
    found: list[Finding]  # the list of ``run``: every finding so far, without N1
    # Set by the phases only, so no caller can hand in a proof (plan Z1.2.5p, D16).
    last: tuple[Finding, ...] = field(default=(), init=False)  # the findings of the phase before
    counter: ReadCounter = field(default_factory=ReadCounter, init=False)
    key_clean: bool = field(default=False, init=False)
    reader: Holder | None = field(default=None, init=False)  # whose key reads
    # Every active key of the organization, for the events; ``None``: no proof, never "no keys".
    active_keys: tuple[ListedKey, ...] | None = field(default=None, init=False)
    no_application: bool = field(default=False, init=False)  # the proof of the first bootstrap
    organization_read: bool = field(default=False, init=False)
    # Who created every key; until part v it says nothing about the login before a creation, so
    # ``key-creations`` is not in ``DONE``.
    creations_checked: bool = field(default=False, init=False)
    config: ScwToolConfig | None = field(default=None, init=False)


# The findings of a phase that ran, or ``None`` from one that may not start, which ends the
# list. Never ``()`` for the second: it reads as "ran and found nothing", so the check would be
# skipped without a trace.
type _Phase = Callable[[_Phases], tuple[Finding, ...] | None]


def _read_key(now: _Phases, bootstrap: bool) -> tuple[Finding, ...]:
    online = online_key_identity(now.api, now.key, now.tenancy, bootstrap)
    now.key_clean = not online.findings
    now.reader = reader_of(now.tenancy, online.application_id, online.user_id)
    if now.key_clean and now.scaleway is not None:
        now.scaleway = replace(
            now.scaleway,
            application_id=online.application_id,
            key_lifetime_s=online.key_lifetime_s,
            expires_in_s=online.expires_in_s,
            user_id=now.reader.identifier if now.reader and now.reader.issues_keys else None,
        )
    return online.findings


def _key_identity(now: _Phases) -> tuple[Finding, ...] | None:
    return _read_key(now, False)


def _bootstrap_key_identity(now: _Phases) -> tuple[Finding, ...] | None:
    findings = _read_key(now, True)
    return (*findings, *check_bootstrap_run(now.reader)) if now.key_clean else findings


def _org_projects(now: _Phases) -> tuple[Finding, ...] | None:
    if not now.key_clean:
        return None
    if now.reader is None:  # the key's phase excludes it; explicit, not a missing proof only
        return (not_plan_key(),)
    return online_org_projects(now.api, now.key, now.tenancy, now.counter)


def _iam_keys_users(now: _Phases) -> tuple[Finding, ...] | None:
    if ends_reads(now.last):
        return None
    if now.reader is None:
        return (not_plan_key(),)
    checked = online_iam_keys_users(now.api, now.key, now.tenancy, now.counter, now.reader)
    now.active_keys, now.no_application = checked.active, checked.no_application
    return checked.findings


def _iam_policies(now: _Phases) -> tuple[Finding, ...] | None:
    if ends_reads(now.last):
        return None
    if now.reader is None:  # ``check_policies`` would judge nobody's read sets and find nothing
        return (not_plan_key(),)
    return online_iam_policies(now.api, now.key, now.tenancy, now.counter, now.reader)


def _audit_alerts(now: _Phases) -> tuple[Finding, ...] | None:
    if ends_reads(now.last):
        return None
    if now.reader is None:
        return (not_plan_key(),)
    findings = online_audit_alerts(now.api, now.key, now.tenancy, now.counter)
    now.organization_read = True
    return findings


def _key_creations(now: _Phases) -> tuple[Finding, ...] | None:
    if ends_reads(now.last):
        return None
    if now.reader is None:
        return (not_plan_key(),)
    date_ns = now.counter.last_date_ns
    if date_ns is None:  # no list was read whole, and each of them has a finding of its own
        return None
    if date_ns < AVAILABLE_NS:  # a window from before 1970: no real ``Date``
        return (response_finding("ListEvents"),)
    checked = online_key_creations(
        now.api, now.key, now.tenancy, now.active_keys, events_window(date_ns)
    )
    now.creations_checked = checked.checked
    return checked.findings


def _tofu_env(now: _Phases) -> tuple[Finding, ...] | None:
    proved = now.organization_read and now.creations_checked
    if not proved or not tool_env_allowed(now.found):
        return None
    approved = any(finding.code == BOOTSTRAP for finding in now.found)
    if now.reader is None or (now.reader.issues_keys and not (approved and now.no_application)):
        return (enforce_finding(),)
    now.config = tool_config(now.key)
    return ()


ONLINE: Final[tuple[_Phase, ...]] = (
    _key_identity,
    _org_projects,
    _iam_keys_users,
    _iam_policies,
    _audit_alerts,
    _key_creations,
    _tofu_env,
)
# One list for both stages but for the phase of the key: a later part adds its phase once.
BOOTSTRAP_ONLINE: Final[tuple[_Phase, ...]] = (_bootstrap_key_identity, *ONLINE[1:])


def _run_phases(phases: tuple[_Phase, ...], now: _Phases) -> None:
    for phase in phases:
        findings = phase(now)
        if findings is None:
            return
        now.found.extend(findings)
        now.last = findings


@dataclass(frozen=True)
class ScalewayAccountGuard:
    """``AccountGuard`` of a Scaleway stage; ``aws`` are the ports of the backend's guard,
    ``files`` reads the Scaleway configuration file, ``api`` reads the Scaleway API and
    ``store`` writes the generated profile for tofu."""

    aws: AwsGuardPorts
    files: ScwUserFiles
    api: ScwApi
    store: ScwConfigStore

    def _profile(
        self, context: Context, tenancy: Tenancy, environ: Mapping[str, str], windows: bool
    ) -> ScwProfileCheck:
        """The ``scw-profile`` phase (K3, K4); no findings where it does not run."""
        if context.scw_profile is None:
            return ScwProfileCheck((no_profile_finding(),))
        paths = config_paths(environ, windows)
        if isinstance(paths, Finding):
            return ScwProfileCheck(())  # GUARD-ENV-005 of scw_env_findings already stops
        primary = self.files.read_config(paths.primary)
        fallback = None
        if paths.fallback is not None and not isinstance(primary, Finding):
            fallback = self.files.read_config(paths.fallback)
        data = choose_file(primary, fallback)
        if isinstance(data, Finding):
            return ScwProfileCheck((data,))
        return check_profile(data, context.scw_profile, tenancy, context.environment)

    @contextmanager
    def run(
        self,
        context: Context,
        tenancy: Tenancy | None,
        environ: Mapping[str, str],
        *,
        windows: bool,
    ) -> Iterator[GuardOutcome]:
        profile = None if context.aws_profile is None else context.aws_profile.name
        platform = stage_platform(context, tenancy)
        if platform != "scaleway" or tenancy is None:
            # A stage of another platform never passes here (W-R18, the other direction).
            refused = platform if isinstance(platform, Finding) else enforce_finding()
            yield GuardOutcome((refused,), GuardData(profile=profile), None, None, None, ())
            return
        incomplete = incomplete_finding()
        block = [] if incomplete is None else [incomplete]
        # J6, J7, K3: the EU phases on every Scaleway stage, whatever the AWS phase finds.
        checked = self._profile(context, tenancy, environ, windows)
        eu = [*scw_env_findings(environ, windows), *checked.findings]
        backend = backend_stage(tenancy)
        if isinstance(backend, Finding):
            yield GuardOutcome(
                _sorted([backend, *eu, *block]), GuardData(profile=profile), None, None, None, ()
            )
            return
        ports = self.aws
        # J1, J2: the offline phase of the backend account once, with the stage's TLS lists.
        offline = aws_guard.offline_aws_check(
            context, tenancy, environ, ports.files, windows, backend=backend, tls=SCW_TLS
        )
        found = [*offline.findings, *eu]
        if _stops(found):
            # D12, W2: a stopping finding of an offline phase starts nothing.
            outcome = GuardOutcome(
                _sorted([*found, *block]), GuardData(profile=profile), None, None, None, ()
            )
            yield outcome
            return
        with aws_guard.guard_aws(
            context,
            tenancy,
            environ,
            ports.files,
            ports.store,
            ports.source,
            windows=windows,
            backend=backend,
            offline=offline,
        ) as guarded:
            result = guarded.result
            found = [*result.findings, *eu]  # without N1 (DM1, W-N5)
            scaleway = checked.data
            profile_key = checked.profile
            config: ScwToolConfig | None = None
            if profile_key is not None and not _stops(found):
                now = _Phases(self.api, tenancy, profile_key, scaleway, found)
                _run_phases(BOOTSTRAP_ONLINE if context.environment is None else ONLINE, now)
                scaleway, config = now.scaleway, now.config
            found.extend(block)
            backend_env, worker = guarded.tool_env, guarded.worker
            if (
                config is None
                or backend_env is None
                or worker is None
                or not tool_env_allowed(found)
            ):
                # The backend's tool_env alone is never the stage's (FA19, D1, D8).
                yield GuardOutcome(
                    _sorted(found), result.data, scaleway, None, None, guarded.cleanup_findings
                )
                return
            cleanup: list[Finding] = []
            with self.store.materialize(config) as materialized:
                paths = materialized.paths
                if isinstance(paths, Finding):
                    found.append(paths)
                    yield GuardOutcome(_sorted(found), result.data, scaleway, None, None, cleanup)
                else:
                    tool_env = self.store.tool_env(backend_env, paths, config.profile)
                    yield GuardOutcome(
                        _sorted(found), result.data, scaleway, tool_env, worker, cleanup
                    )
            cleanup.extend(materialized.cleanup_findings)
        cleanup.extend(guarded.cleanup_findings)
