"""A new command without the guard fails this test (plan Z1.2.6, acceptance; D1, D4, D9).

Every leaf command of ``infra`` has exactly one mark on the callback Typer registered:
``cloud_command`` (the account guard before the body) or ``local_command`` with a reason.
``problems`` walks the whole command tree. Its hits are shown on apps built here: an
unmarked command, the cloud decorator above ``@app.command`` (it then marks a function
Typer never sees, F10), two marks in either order, a cloud mark on a group's callback and a
cloud command outside ``CONTEXT_COMMANDS``. Groups without a command are hidden from the
help, and only they (audit 2026-11-24, D2).
"""

from collections.abc import Callable
from typing import Any

import pytest
import typer

from infra.app.guard import GuardedSession
from infra.cli.cloud import (
    CLOUD,
    LOCAL,
    Guards,
    cloud_command,
    command_kinds,
    local_command,
    local_reason,
)
from infra.cli.context_options import (
    CONTEXT_COMMANDS,
    AwsProfileOption,
    ClientOption,
    EnvOption,
    ProjectOption,
    RepoOption,
    ScwProfileOption,
)
from infra.cli.main import _new_typer, build_app, main
from infra.cli.output import CommandResult

Path = tuple[str, ...]

# The reviewed classification of today's commands (plan Z1.2.6, "Interfejsy"); a new
# command changes this set and the change is visible in review.
LOCAL_COMMANDS: frozenset[Path] = frozenset(
    {
        ("blueprint", "expand"),
        ("context",),
        ("doctor",),
        ("init",),
        ("log", "verify"),
        ("readiness", "price"),
        ("readiness", "render"),
        ("render",),
        ("spec", "schema"),
        ("spec", "show"),
        ("tools", "install"),
        ("validate",),
    }
)
CLOUD_COMMANDS: frozenset[Path] = frozenset({("log", "verify-bucket")})  # plan Z1.11.7i


def is_group(command: Any) -> bool:
    # Typer 0.27 has its own copy of click, so the type is not click.Group.
    return isinstance(getattr(command, "commands", None), dict)


def walk(command: Any, path: Path = ()) -> list[tuple[Path, Any]]:
    found = [(path, command)]
    for name, sub in sorted(getattr(command, "commands", {}).items()):
        found.extend(walk(sub, (*path, name)))
    return found


def leaves(app: typer.Typer) -> dict[Path, Any]:
    return {path: cmd for path, cmd in walk(typer.main.get_command(app)) if not is_group(cmd)}


def problems(app: typer.Typer, context_commands: frozenset[Path]) -> list[str]:
    """Every command of ``app`` that breaks the classification, with its path."""
    try:
        root = typer.main.get_command(app)
    except RuntimeError as exc:
        # Typer refuses a parameter typed GuardedSession: cloud_command is not right under
        # @app.command, so the session is not hidden (and infra would not start at all).
        return [f"infra: the commands do not build ({exc}); put cloud_command under @app.command"]
    found: list[str] = []
    for path, command in walk(root):
        name = " ".join(("infra", *path))
        kinds = command_kinds(command.callback)
        if is_group(command):
            if CLOUD in kinds:
                found.append(f"{name}: a group's callback is marked cloud")
        elif not kinds:
            found.append(
                f"{name}: not classified; put cloud_command(...) or local_command(reason) "
                "under @app.command"
            )
        elif len(kinds) > 1:
            found.append(f"{name}: marked both cloud and local")
        elif kinds == (CLOUD,) and path not in context_commands:
            found.append(f"{name}: a cloud command missing from CONTEXT_COMMANDS")
    return found


# --- the real application ------------------------------------------------------------------


def test_every_command_of_infra_is_classified() -> None:
    assert problems(build_app(), CONTEXT_COMMANDS) == []


def test_the_classification_of_todays_commands() -> None:
    kinds = {path: command_kinds(cmd.callback) for path, cmd in leaves(build_app()).items()}
    assert kinds == dict.fromkeys(LOCAL_COMMANDS, (LOCAL,)) | dict.fromkeys(
        CLOUD_COMMANDS, (CLOUD,)
    )
    reasons = [
        local_reason(cmd.callback) for p, cmd in leaves(build_app()).items() if p in LOCAL_COMMANDS
    ]
    assert all(reason and reason.strip() for reason in reasons), reasons


# --- hits and a miss on apps built here ----------------------------------------------------


def no_ports() -> Guards:
    raise AssertionError("the checker must not build the guards")


def new_app() -> typer.Typer:
    # infra's own settings: without them Rich draws the help and, under GITHUB_ACTIONS or
    # FORCE_COLOR, puts colour codes inside the option names (impl-rv Z1.2.6 r1, note 1).
    app = _new_typer("Test commands.")

    @app.callback()
    def root() -> None:
        """A callback keeps a one-command app a group."""

    return app


def cloud_body() -> Callable[..., CommandResult]:
    """A new function per call, so a mark never leaks from one app to another."""

    def plan(
        session: GuardedSession,
        repo: RepoOption = None,
        client: ClientOption = None,
        project: ProjectOption = None,
        env: EnvOption = None,
        aws_profile: AwsProfileOption = None,
        scw_profile: ScwProfileOption = None,
    ) -> CommandResult:
        del session, repo, client, project, env, aws_profile, scw_profile
        return CommandResult()

    return plan


def local_body() -> Callable[..., CommandResult]:
    def status() -> CommandResult:
        return CommandResult()

    return status


def unmarked() -> typer.Typer:
    app = new_app()
    app.command("plan")(local_body())
    return app


def cloud_above_command() -> typer.Typer:
    app = new_app()
    cloud_command(no_ports)(app.command("plan")(cloud_body()))
    return app


def untyped_body() -> Callable[..., CommandResult]:
    def plan(
        session: object = None,
        repo: RepoOption = None,
        client: ClientOption = None,
        project: ProjectOption = None,
        env: EnvOption = None,
        aws_profile: AwsProfileOption = None,
        scw_profile: ScwProfileOption = None,
    ) -> CommandResult:
        del session, repo, client, project, env, aws_profile, scw_profile
        return CommandResult()

    plan.__annotations__.pop("session")  # Typer takes an unannotated parameter as text
    return plan


def untyped_cloud_above_command() -> typer.Typer:
    app = new_app()
    cloud_command(no_ports)(app.command("plan")(untyped_body()))
    return app


def local_above_cloud() -> typer.Typer:
    app = new_app()
    app.command("plan")(local_command("a reason")(cloud_command(no_ports)(cloud_body())))
    return app


def cloud_above_local() -> typer.Typer:
    app = new_app()
    app.command("plan")(cloud_command(no_ports)(local_command("a reason")(cloud_body())))
    return app


def cloud_group_callback() -> typer.Typer:
    app = new_app()
    group = _new_typer("Stage commands.")
    group.callback()(cloud_command(no_ports)(cloud_body()))
    group.command("status")(local_command("a reason")(local_body()))
    app.add_typer(group, name="stage")
    return app


@pytest.mark.parametrize(
    ("build", "expected"),
    [
        pytest.param(unmarked, "infra plan: not classified", id="no-mark"),
        pytest.param(cloud_above_command, "infra: the commands do not build", id="wrong-order"),
        pytest.param(
            untyped_cloud_above_command, "infra plan: not classified", id="wrong-order-untyped"
        ),
        pytest.param(local_above_cloud, "infra plan: marked both", id="local-over-cloud"),
        pytest.param(cloud_above_local, "infra plan: marked both", id="cloud-over-local"),
        pytest.param(cloud_group_callback, "infra stage: a group's callback", id="group-callback"),
    ],
)
def test_a_command_without_one_classification_fails(
    build: Callable[[], typer.Typer], expected: str
) -> None:
    (problem,) = problems(build(), frozenset({("plan",)}))
    assert problem.startswith(expected), problem


def test_a_cloud_command_outside_the_context_commands_fails() -> None:
    app = new_app()
    app.command("plan")(cloud_command(no_ports)(cloud_body()))
    assert problems(app, frozenset()) == [
        "infra plan: a cloud command missing from CONTEXT_COMMANDS"
    ]
    assert problems(app, frozenset({("plan",)})) == []


def test_classified_commands_pass_also_in_a_subgroup() -> None:
    app = new_app()
    app.command("doctor")(local_command("host only")(local_body()))
    stage = _new_typer("Stage commands.")
    stage.callback()(lambda: None)
    stage.command("plan")(cloud_command(no_ports)(cloud_body()))
    stage.command("status")(local_command("reads files")(local_body()))
    app.add_typer(stage, name="stage")
    assert problems(app, frozenset({("stage", "plan")})) == []
    kinds = {path: command_kinds(cmd.callback) for path, cmd in leaves(app).items()}
    assert kinds == {
        ("doctor",): (LOCAL,),
        ("stage", "plan"): (CLOUD,),
        ("stage", "status"): (LOCAL,),
    }


# --- the decorators themselves (D4) --------------------------------------------------------


def test_cloud_command_needs_the_context_options_and_the_session() -> None:
    def no_options(session: GuardedSession) -> CommandResult:
        del session
        return CommandResult()

    def no_session(
        repo: RepoOption = None,
        client: ClientOption = None,
        project: ProjectOption = None,
        env: EnvOption = None,
        aws_profile: AwsProfileOption = None,
        scw_profile: ScwProfileOption = None,
    ) -> CommandResult:
        return CommandResult()

    with pytest.raises(TypeError, match="repo, client, project, env, aws_profile, scw_profile"):
        cloud_command(no_ports)(no_options)
    with pytest.raises(TypeError, match="session"):
        cloud_command(no_ports)(no_session)


def test_local_command_needs_a_reason() -> None:
    with pytest.raises(ValueError, match="reason"):
        local_command(" ")


def test_the_session_is_hidden_from_typer(capsys: pytest.CaptureFixture[str]) -> None:
    app = new_app()
    app.command("plan")(cloud_command(no_ports)(cloud_body()))
    assert main(["plan", "--help"], app=app) == 0
    out = capsys.readouterr().out
    assert "--repo" in out
    assert "session" not in out.lower()
    assert main(["plan", "--session", "x"], app=app) == 1
    err = capsys.readouterr().err
    assert "No such option: --session" in err
    assert "[CLI-USAGE-001]" in err


# --- groups without a command stay out of the help (D9) ------------------------------------


def help_commands(text: str) -> list[str]:
    """Names in the "Commands:" section: lines indented by exactly two spaces."""
    _, found, section = text.partition("\nCommands:\n")
    assert found, text
    return [
        line.split()[0] for line in section.splitlines() if line[:2] == "  " and line[2:3] != " "
    ]


def test_the_help_lists_no_hidden_group(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == 0
    assert help_commands(capsys.readouterr().out) == [
        "doctor",
        "init",
        "context",
        "validate",
        "render",
        "blueprint",
        "spec",
        "log",
        "readiness",
        "tools",
    ]


def test_a_group_is_hidden_exactly_when_it_has_no_command() -> None:
    groups = {
        path: cmd
        for path, cmd in walk(typer.main.get_command(build_app()))
        if path and is_group(cmd)
    }
    names = ("blueprint", "log", "readiness", "spec", "stage", "state", "tools")
    assert set(groups) == {(name,) for name in names}
    assert {path: cmd.hidden for path, cmd in groups.items()} == {
        path: not cmd.commands for path, cmd in groups.items()
    }


def test_a_hidden_group_still_answers(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["stage", "--help"]) == 0
    assert "Usage:" in capsys.readouterr().out
    assert main(["stage"]) == 1
    err = capsys.readouterr().err
    assert "Missing command." in err
    assert "[CLI-USAGE-001]" in err
