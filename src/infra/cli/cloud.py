"""Every command is a cloud command or a local one (plan Z1.2.6, D1, D4, D5, D7).

``cloud_command(guards)`` and ``local_command(reason)`` go **under** ``@app.command``, so the
mark is on the function Typer registers: Typer copies the function's ``__dict__`` to the
command's ``callback``, and ``command_kinds`` reads it there. A decorator above
``@app.command`` leaves the registered command unmarked, and ``tests/cli/test_command_kinds.py``
fails every unmarked command, every command with both marks, a cloud mark on a group's
callback and a cloud command outside ``CONTEXT_COMMANDS``.

A cloud command's body takes ``session: GuardedSession``, which Typer never sees (the
wrapper's ``__signature__`` drops it). Before the body the wrapper resolves the context from
the command's context options, gives the guard and the body the same read of
``project.yaml`` (D5) and calls ``run_guarded``: the body runs only behind the account
guard of the stage's platform (D2; plan Z1.2.5a, D1). ``local_command`` is a declaration,
not a proof; the structural scan of ``cli/`` keeps the guard and the cloud adapters in this
file.

``account_guards`` (through ``aws_guard_ports``) is the only place in ``cli/`` that builds the
guards of both platforms with the real subprocess and files, and nothing passes it by
default (D7): tests hand ``cloud_command`` stand-ins. The same holds
for the log mode's subprocess and ``aws_log_backend`` (plan Z1.11.7g, D12); no command uses
it yet (Z1.10.5, Z1.5.8b).
"""

import functools
import inspect
import os
import sys
from collections.abc import Callable, Mapping
from typing import Any, Final

from infra.adapters.aws.decision_log import AwsLogBackendAdapter, WorkerLogRunner
from infra.adapters.aws.files import TempConfigStore, UserFilesReader
from infra.adapters.aws.identity import WorkerIdentitySource
from infra.adapters.fs.discovery import discover, logical_cwd
from infra.adapters.scaleway.files import ScwConfigReader
from infra.adapters.scaleway.http import ScwHttpApi
from infra.adapters.scaleway.store import TempScwConfigStore
from infra.app.context import resolve_context
from infra.app.guard import (
    AwsAccountGuard,
    AwsGuardPorts,
    GuardedSession,
    merge_findings,
    run_guarded,
)
from infra.app.scw_guard import ScalewayAccountGuard
from infra.cli.context_options import context_request
from infra.cli.output import CommandResult
from infra.domain.catalog.models import Platform
from infra.domain.results import Blocked, Failed
from infra.ports.account_guard import AccountGuard
from infra.ports.aws_log import AwsLogBackend

CLOUD: Final = "cloud"
LOCAL: Final = "local"
# Two attributes, not one with a value: a second mark must not overwrite the first silently
# (plan-rv Z1.2.6, condition 1); functools.wraps copies both to the wrapper.
_CLOUD_MARK: Final = "__infra_cloud_command__"
_LOCAL_MARK: Final = "__infra_local_command__"
SESSION: Final = "session"
CONTEXT_PARAMETERS: Final = ("repo", "client", "project", "env", "aws_profile", "scw_profile")

Body = Callable[..., CommandResult]
Guards = Mapping[Platform, AccountGuard]


def command_kinds(callback: object) -> tuple[str, ...]:
    """The marks on a command's callback: ``()``, ``("cloud",)``, ``("local",)`` or both."""
    kinds = []
    if getattr(callback, _CLOUD_MARK, False) is True:
        kinds.append(CLOUD)
    if isinstance(getattr(callback, _LOCAL_MARK, None), str):
        kinds.append(LOCAL)
    return tuple(kinds)


def local_reason(callback: object) -> str | None:
    reason = getattr(callback, _LOCAL_MARK, None)
    return reason if isinstance(reason, str) else None


def local_command[F: Callable[..., Any]](reason: str) -> Callable[[F], F]:
    """Mark a command that touches no client cloud account; ``reason`` says why."""
    if not reason.strip():
        msg = "local_command needs a reason"
        raise ValueError(msg)

    def mark(func: F) -> F:
        setattr(func, _LOCAL_MARK, reason)
        return func

    return mark


def cloud_command(guards: Callable[[], Guards]) -> Callable[[Body], Body]:
    """Run the command's body only behind the account guard (plan Z1.2.6, D2-D5).

    ``guards`` builds the guards of the platforms per call: ``account_guards`` in a real
    command, stand-ins in tests. The function needs the context options and ``session``.
    """

    def decorate(func: Body) -> Body:
        signature = inspect.signature(func)
        missing = [p for p in (*CONTEXT_PARAMETERS, SESSION) if p not in signature.parameters]
        if missing:
            msg = f"cloud command {func.__name__} needs the parameters {', '.join(missing)}"
            raise TypeError(msg)
        visible = signature.replace(
            parameters=[p for p in signature.parameters.values() if p.name != SESSION]
        )

        @functools.wraps(func)
        def guarded(*args: Any, **kwargs: Any) -> CommandResult:
            bound = visible.bind(*args, **kwargs)
            # Typer passes every option; a caller outside Typer (a test, MCP in M3.8) gets the
            # defaults instead of a KeyError (impl-rv Z1.2.6 r1, note 6).
            bound.apply_defaults()
            return _run(func, bound.arguments, guards())

        # Typer reads __signature__ (F9); mypy does not know the attribute on a function.
        guarded.__signature__ = visible  # type: ignore[attr-defined]
        setattr(guarded, _CLOUD_MARK, True)
        return guarded

    return decorate


def _run(func: Body, options: dict[str, Any], guards: Guards) -> CommandResult:
    # One snapshot of the environment for the context, the start directory and the guard.
    environ = dict(os.environ)
    request = context_request(
        client=options["client"],
        project=options["project"],
        env=options["env"],
        aws_profile=options["aws_profile"],
        scw_profile=options["scw_profile"],
        environ=environ,
    )
    found = discover(logical_cwd(environ), options["repo"])
    context, warnings = resolve_context(request, found)
    # One Tenancy for the guard and the body (D5): resolve_context read project.yaml before,
    # but only the context's identifiers come from that read.
    tenancy = None if context.project is None else found.tenancy(context.project)

    def body(session: GuardedSession) -> CommandResult:
        return func(**options, session=session)

    try:
        run = run_guarded(context, tenancy, environ, guards, body, windows=sys.platform == "win32")
    except Blocked as exc:
        raise Blocked(*merge_findings(warnings, exc.findings), data=exc.data) from None
    except Failed as exc:
        raise Failed(*merge_findings(warnings, exc.findings)) from None
    result = run.value if run.ran and run.value is not None else CommandResult()
    findings = merge_findings(warnings, run.findings, result.findings)
    return CommandResult(findings=list(findings), data=result.data, text=result.text)


def aws_guard_ports() -> AwsGuardPorts:
    """The real ports: the user's files, the generated directory and the subprocess."""
    return AwsGuardPorts(
        files=UserFilesReader(), store=TempConfigStore(), source=WorkerIdentitySource()
    )


def account_guards() -> Guards:
    """The real guards of both platforms (plan Z1.2.5a, D1). A Scaleway stage gets the AWS
    guard of the backend account, the reader of the Scaleway configuration file (plan
    Z1.2.5k), the client of the Scaleway API, always without arguments (plan Z1.2.5m, W4), and
    the store of tofu's profile (plan Z1.2.5i); building them starts, reads and writes
    nothing."""
    return {
        "aws": AwsAccountGuard(aws_guard_ports()),
        "scaleway": ScalewayAccountGuard(
            aws_guard_ports(), ScwConfigReader(), ScwHttpApi(), TempScwConfigStore()
        ),
    }


def aws_log_backend() -> AwsLogBackend:
    """The real backend of the decision log: the log mode's subprocess (plan Z1.11.7g, D12).
    Building it starts nothing; each run needs the guard's ``WorkerAccess``."""
    return AwsLogBackendAdapter(WorkerLogRunner())
