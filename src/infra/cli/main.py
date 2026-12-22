"""The ``infra`` command line: exit codes 0-3 and the ``--json`` envelope (ADR-010)."""

import errno
import io
import os
import re
import signal
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Annotated, Any, NoReturn

import typer
from typer.core import TyperCommand

from infra import __version__
from infra.adapters.blueprints import load_blueprints
from infra.adapters.catalog import load_catalogs
from infra.adapters.fs.discovery import discover, logical_cwd
from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.readiness_files import ReadinessFiles
from infra.adapters.fs.repo_files import LocalRepoFiles
from infra.adapters.report import load_report
from infra.adapters.tools import doctor as tool_doctor
from infra.adapters.tools import install as tool_install
from infra.adapters.tools.lock import TOOL_NAMES
from infra.app.blueprint import ExpandRequest, run_expand
from infra.app.context import resolve_context
from infra.app.init import run_init
from infra.app.log_verify import LogVerifyRequest, run_log_verify
from infra.app.readiness_render import render_report
from infra.app.spec_show import run_spec_show
from infra.app.validate import ValidateRequest, run_validate
from infra.cli.cloud import local_command
from infra.cli.context_options import (
    AwsProfileOption,
    ClientOption,
    EnvOption,
    ProjectOption,
    RepoOption,
    ScwProfileOption,
    context_request,
)
from infra.cli.exit_codes import ExitCode, exit_code_for
from infra.cli.output import CommandResult, Envelope, render_findings, render_json
from infra.cli.terminal import prompting
from infra.cli.trace import format_trace
from infra.domain.log.chain import Anchor
from infra.domain.results import Blocked, Failed, Finding, LeftBehind, sanitize_text
from infra.domain.serialization import dumps_json
from infra.domain.spec.schema import stack_schema

JSON_FLAG = "--json"
_END_OF_OPTIONS = "--"
_TEXT_EXIT_FLAGS = frozenset({"--help", "--version"})
_CONTEXT_SETTINGS: dict[str, Any] = {"terminal_width": 80, "max_content_width": 80}
# uv's convention for user binaries, on every system (plan Z1.1.10b, P4).
DEFAULT_BIN_DIR = Path("~/.local/bin")

_GROUPS = {
    "stage": "Stage commands.",
    "state": "State commands.",
}
_ANCHOR = re.compile(r"([1-9][0-9]{0,7}):([0-9a-f]{64})")


def _new_typer(help_text: str) -> typer.Typer:
    # Plain text output (no rich, no shell completion) keeps help and errors
    # identical in terminals, pipes and CI.
    return typer.Typer(
        help=help_text,
        rich_markup_mode=None,
        pretty_exceptions_enable=False,
        add_completion=False,
        no_args_is_help=False,
        context_settings=_CONTEXT_SETTINGS,
    )


class _PlainUsage(TyperCommand):
    """A required argument in the usage line as ``NAME``, as in docs/commands/, not as
    Typer's ``{NAME}`` (impl-rv Z1.3.10c r1, minor 3)."""

    def collect_usage_pieces(self, ctx: Any) -> list[str]:  # click.Context, via typer
        pieces = super().collect_usage_pieces(ctx)
        return [p[1:-1] if p.startswith("{") and p.endswith("}") else p for p in pieces]


def _require_subcommand(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        ctx.fail("Missing command.")


def _anchor(value: str | None) -> Anchor | None:
    """``SEQ:HASH``; the message never repeats the value."""
    if value is None:
        return None
    found = _ANCHOR.fullmatch(value)
    if found is None:
        msg = (
            "must be SEQ:HASH: SEQ a number from 1 to 99999999 without leading zeros, "
            "HASH 64 lowercase hex digits"
        )
        raise typer.BadParameter(msg, param_hint="--anchor")
    return Anchor(int(found.group(1)), found.group(2))


def _show_version(value: bool) -> None:
    if value:
        typer.echo(f"infra {__version__}")
        raise typer.Exit


def build_app() -> typer.Typer:
    """Build the ``infra`` application with its command groups."""
    app = _new_typer("Spec-driven infrastructure agent. It never changes cloud resources.")

    @app.callback(invoke_without_command=True)
    def root(
        ctx: typer.Context,
        version: Annotated[
            bool,
            typer.Option(
                "--version", callback=_show_version, is_eager=True, help="Show the version."
            ),
        ] = False,
        json_output: Annotated[
            bool,
            typer.Option(
                JSON_FLAG, help="Print one JSON envelope (infra.cli/v0) on stdout, anywhere."
            ),
        ] = False,
    ) -> None:
        # --json is consumed by main() before parsing; the option exists for --help.
        del version, json_output
        _require_subcommand(ctx)

    @app.command("doctor", help="Check the pinned external tools: versions and checksums.")
    @local_command("checks the tools on this host")
    def doctor() -> CommandResult:
        checks = tool_doctor.check_tools()
        return CommandResult(
            findings=[check.finding for check in checks if check.finding is not None],
            data=tool_doctor.doctor_data(checks),
            text=tool_doctor.doctor_text(checks),
        )

    @app.command(
        "init",
        help=(
            "Lay out a client repository: .gitignore, .gitattributes and README.md. "
            "Never overwrites a file and never writes outside PATH."
        ),
    )
    @local_command("writes files in the client repository")
    def init(
        path: Annotated[
            Path,
            typer.Argument(help="Directory of the client repository (default: current)."),
        ] = Path(),
    ) -> CommandResult:
        try:
            root = RepoRoot.resolve(path)
        except OSError:
            raise Failed(
                Finding(
                    source="init",
                    severity="error",
                    code="INIT-TARGET-001",
                    message="PATH is not an existing directory. Give an existing directory.",
                )
            ) from None
        result = run_init(LocalRepoFiles(root))
        return CommandResult(findings=result.findings, data=result.data(), text=result.text())

    @app.command(
        "context",
        help=(
            "Show the client, project, environment, stage and profiles of this call. "
            "Read-only and offline; flags only fill what the directory does not give."
        ),
    )
    @local_command("reads the client repository, offline")
    def context(
        repo: RepoOption = None,
        client: ClientOption = None,
        project: ProjectOption = None,
        env: EnvOption = None,
        aws_profile: AwsProfileOption = None,
        scw_profile: ScwProfileOption = None,
    ) -> CommandResult:
        request = context_request(
            client=client,
            project=project,
            env=env,
            aws_profile=aws_profile,
            scw_profile=scw_profile,
        )
        found = discover(logical_cwd(os.environ), repo)
        resolved, warnings = resolve_context(request, found)
        return CommandResult(findings=warnings, data=resolved.data(), text=resolved.text())

    @app.command(
        "validate",
        help=(
            "Check every spec.yaml of the project: each file, its place, the rules of its "
            "environment and the catalogues. Read-only and offline."
        ),
    )
    @local_command("reads the client repository, offline")
    def validate(
        repo: RepoOption = None,
        client: ClientOption = None,
        project: ProjectOption = None,
        env: EnvOption = None,
        aws_profile: AwsProfileOption = None,
        scw_profile: ScwProfileOption = None,
    ) -> CommandResult:
        context = context_request(
            client=client,
            project=project,
            env=env,
            aws_profile=aws_profile,
            scw_profile=scw_profile,
        )
        found = discover(logical_cwd(os.environ), repo)
        result = run_validate(
            ValidateRequest(context),
            found,
            found.environments,
            found.environment_reader,
            found,
            load_catalogs(),
            today=datetime.now(UTC).date(),  # read once, here (plan Z1.3.9, D7)
        )
        return CommandResult(findings=list(result.findings), data=result.data(), text=result.text())

    blueprint = _new_typer("Blueprints: ready sets of spec.yaml files for new stages (ADR-026).")
    blueprint.callback(invoke_without_command=True)(_require_subcommand)

    @blueprint.command(
        "expand",
        cls=_PlainUsage,
        help=(
            "Write the spec.yaml files of new stages of the environment from blueprint NAME. "
            "Offline; never changes an existing file and writes all files or none."
        ),
    )
    @local_command("writes spec.yaml files of new stages in the client repository, offline")
    def blueprint_expand(
        name: Annotated[
            str,
            typer.Argument(help="The blueprint, e.g. data.", metavar="NAME", show_default=False),
        ],
        sets: Annotated[
            list[str] | None,
            typer.Option("--set", help="A parameter as NAME=VALUE; once per parameter."),
        ] = None,
        repo: RepoOption = None,
        client: ClientOption = None,
        project: ProjectOption = None,
        env: EnvOption = None,
        aws_profile: AwsProfileOption = None,
        scw_profile: ScwProfileOption = None,
    ) -> CommandResult:
        context = context_request(
            client=client,
            project=project,
            env=env,
            aws_profile=aws_profile,
            scw_profile=scw_profile,
        )
        found = discover(logical_cwd(os.environ), repo)
        result = run_expand(
            ExpandRequest(context, name, tuple(sets or ())),
            found,
            found.environments,
            found.environment_files,
            load_blueprints(),
            load_catalogs(),
            today=datetime.now(UTC).date(),  # read once, here (D10)
            tool_version=__version__,
        )
        return CommandResult(findings=list(result.findings), data=result.data(), text=result.text())

    app.add_typer(blueprint, name="blueprint")

    spec = _new_typer("Specification commands.")
    spec.callback(invoke_without_command=True)(_require_subcommand)

    @spec.command(
        "show",
        help=(
            "Show the specification of the bootstrap stages, derived from project.yaml, with "
            "its spec_hash. Read-only and offline."
        ),
    )
    @local_command("reads client.yaml and project.yaml, offline")
    def spec_show(
        stage: Annotated[
            str | None,
            typer.Argument(
                help="A bootstrap stage (default: from the directory, else all of the project).",
                metavar="STAGE",
                show_default=False,
            ),
        ] = None,
        repo: RepoOption = None,
        client: ClientOption = None,
        project: ProjectOption = None,
        env: EnvOption = None,
        aws_profile: AwsProfileOption = None,
        scw_profile: ScwProfileOption = None,
    ) -> CommandResult:
        context = context_request(
            client=client,
            project=project,
            env=env,
            aws_profile=aws_profile,
            scw_profile=scw_profile,
        )
        found = discover(logical_cwd(os.environ), repo)
        result, warnings = run_spec_show(context, stage, found)
        return CommandResult(findings=warnings, data=result.data(), text=result.text())

    @spec.command(
        "schema",
        help=(
            "Print the JSON schema of spec.yaml of this version of infra, for editors. It does "
            "not replace infra validate. Reads no files; offline."
        ),
    )
    @local_command("prints the schema of this version of infra, offline")
    def spec_schema() -> CommandResult:
        schema = stack_schema()
        return CommandResult(data={"schema": schema}, text=dumps_json(schema))

    app.add_typer(spec, name="spec")

    log = _new_typer("Decision log commands.")
    log.callback(invoke_without_command=True)(_require_subcommand)

    @log.command(
        "verify",
        help=(
            "Check the integrity of the decision log queue of the project in the client "
            "repository. Read-only and offline; --anchor SEQ:HASH also checks the last "
            "entry and the end of the chain."
        ),
    )
    @local_command("reads the decision log queue in the client repository, offline")
    def log_verify(
        stage: Annotated[
            str | None,
            typer.Argument(
                help="The stage of one chain; today only bootstrap (default: the project).",
                metavar="STAGE",
                show_default=False,
            ),
        ] = None,
        anchor: Annotated[
            str | None,
            typer.Option(
                "--anchor",
                help="A trusted position SEQ:HASH of the chain of STAGE (needs STAGE).",
                show_default=False,
            ),
        ] = None,
        repo: RepoOption = None,
        client: ClientOption = None,
        project: ProjectOption = None,
        env: EnvOption = None,
        aws_profile: AwsProfileOption = None,
        scw_profile: ScwProfileOption = None,
    ) -> CommandResult:
        context = context_request(
            client=client,
            project=project,
            env=env,
            aws_profile=aws_profile,
            scw_profile=scw_profile,
        )
        request = LogVerifyRequest(context, stage, _anchor(anchor))
        found = discover(logical_cwd(os.environ), repo)
        result, warnings = run_log_verify(request, found, found.decision_queue)
        return CommandResult(findings=warnings, data=result.data(), text=result.text())

    app.add_typer(log, name="log")

    readiness = _new_typer("Reports on leaving AWS.")
    readiness.callback(invoke_without_command=True)(_require_subcommand)

    @readiness.command(
        "render",
        cls=_PlainUsage,
        help=(
            "Check the readiness file FILE and write its report as one HTML page beside it, "
            "with the same name and .html. Offline; replaces only an older report."
        ),
    )
    @local_command("reads one file and writes the report beside it, offline")
    def readiness_render(
        file: Annotated[
            Path,
            typer.Argument(
                help="The data of the report, e.g. readiness.yaml.",
                metavar="FILE",
                show_default=False,
            ),
        ],
    ) -> CommandResult:
        if file.suffix != ".yaml":
            raise typer.BadParameter("must be a file with the extension .yaml", param_hint="FILE")
        files = ReadinessFiles(file)
        report = render_report(files.read(), files.source.name, load_report())
        files.write(report.html)
        path = sanitize_text(file.with_suffix(".html").as_posix())
        return CommandResult(data=report.data(path), text=report.text(path))

    app.add_typer(readiness, name="readiness")

    # Groups without a command yet stay out of the help until their first command (audit
    # 2026-11-24, D2); tests/cli/test_command_kinds.py ties hidden to empty.
    for name, help_text in _GROUPS.items():
        group = _new_typer(help_text)
        group.callback(invoke_without_command=True)(_require_subcommand)
        app.add_typer(group, name=name, hidden=True)

    tools = _new_typer("External tools pinned in tools.lock.yaml.")
    tools.callback(invoke_without_command=True)(_require_subcommand)

    @tools.command(
        "install",
        help=(
            "Install the pinned tools on this host: every download is checked against "
            "tools.lock.yaml before anything is written, and nothing is installed on a "
            "mismatch. Then runs infra doctor."
        ),
    )
    @local_command("downloads the tools' releases; no client cloud account")
    def tools_install(
        names: Annotated[
            list[str] | None,
            typer.Argument(help="Tools to install (default: all).", show_default=False),
        ] = None,
        bin_dir: Annotated[
            Path,
            typer.Option("--bin-dir", help="Directory for the tools (must be on PATH)."),
        ] = DEFAULT_BIN_DIR,
    ) -> CommandResult:
        unknown = sorted(set(names or []) - set(TOOL_NAMES))
        if unknown:
            msg = f"unknown tool(s) {', '.join(unknown)}; expected one of {', '.join(TOOL_NAMES)}"
            raise typer.BadParameter(msg, param_hint="NAMES")
        directory = bin_dir.expanduser()
        if not directory.is_absolute():
            raise typer.BadParameter("must be an absolute path", param_hint="--bin-dir")
        result = tool_install.install_tools(
            [name for name in TOOL_NAMES if name in (names or [])] or None, directory
        )
        return CommandResult(findings=result.findings, data=result.data(), text=result.text())

    app.add_typer(tools, name="tools")
    return app


def extract_json_flag(argv: Sequence[str]) -> tuple[bool, list[str]]:
    """Remove ``--json`` before ``--`` and report whether JSON mode was requested.

    ``--json=<value>`` also requests JSON mode but stays in the arguments, so the
    parser rejects it and the usage error is reported inside the envelope.
    """
    found = False
    rest: list[str] = []
    for index, arg in enumerate(argv):
        if arg == _END_OF_OPTIONS:
            rest.extend(argv[index:])
            break
        if arg == JSON_FLAG:
            found = True
            continue
        if arg.startswith(JSON_FLAG + "="):
            found = True
        rest.append(arg)
    return found, rest


def _requests_text_exit(argv: Sequence[str]) -> bool:
    for arg in argv:
        if arg == _END_OF_OPTIONS:
            return False
        if arg in _TEXT_EXIT_FLAGS:
            return True
    return False


def write_output(stream: IO[str], text: str) -> bool:
    """Write ``text``; return False instead of raising when the reader has gone away."""
    try:
        stream.write(text)
        stream.flush()
    except OSError as exc:
        if not _is_closed_pipe(exc):
            raise
        _silence(stream)
        return False
    return True


def _is_closed_pipe(exc: OSError) -> bool:
    # Windows reports a closed pipe as EINVAL rather than EPIPE.
    return isinstance(exc, BrokenPipeError) or exc.errno in {errno.EPIPE, errno.EINVAL}


def _silence(stream: IO[str]) -> None:
    # Point the descriptor at devnull so the interpreter's final flush cannot fail again.
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, stream.fileno())
    except OSError, ValueError, io.UnsupportedOperation:
        pass


def _cli_finding(code: str, message: str) -> Finding:
    # Click quotes arguments in its messages, so argv can bring control characters.
    return Finding(source="cli", severity="error", code=code, message=sanitize_text(message))


def _usage_finding(exc: typer.TyperException) -> tuple[Finding, str]:
    ctx = getattr(exc, "ctx", None)
    command_path = ctx.command_path if ctx is not None else "infra"
    message = exc.format_message().rstrip(".")
    finding = _cli_finding("CLI-USAGE-001", f"{message}. Try '{command_path} --help' for help.")
    is_missing_command = message == "Missing command"
    group_help = ctx.get_help() + "\n\n" if ctx is not None and is_missing_command else ""
    return finding, group_help


def _internal_finding(reason: str) -> Finding:
    return _cli_finding(
        "CLI-INTERNAL-001", f"{reason} Re-run with INFRA_DEBUG=1 and report the trace."
    )


def _interrupted_finding(message: str) -> Finding:
    return _cli_finding("CLI-INTERRUPTED-001", f"{message} Re-run the command.")


def _result_from_return(value: object, text_exit_allowed: bool) -> CommandResult | int:
    """Map what Typer returned to a result, or to an exit code for --help/--version."""
    if isinstance(value, CommandResult):
        return value
    if value is None:
        return CommandResult()
    # bool is checked first because it is an int subclass.
    if isinstance(value, bool):
        return CommandResult(findings=[_internal_finding("Command returned a bool.")])
    if isinstance(value, int):
        if value == 0 and text_exit_allowed:
            return ExitCode.OK
        if value == 130:  # Typer turns KeyboardInterrupt into exit code 130.
            return CommandResult(findings=[_interrupted_finding("Interrupted.")])
        return CommandResult(findings=[_internal_finding(f"Command exited with code {value}.")])
    return CommandResult(findings=[_internal_finding(f"Command returned {type(value).__name__}.")])


def main(argv: Sequence[str] | None = None, *, app: typer.Typer | None = None) -> int:
    """Run the CLI and return an exit code from 0-3; never raises for CLI errors."""
    json_mode, args = extract_json_flag(sys.argv[1:] if argv is None else argv)
    text_exit_allowed = _requests_text_exit(args)
    command = typer.main.get_command(app if app is not None else build_app())
    stderr_prefix = ""
    try:
        # Explicit args also disable Typer's Windows-only expansion of ~, %VAR% and globs.
        # An approval may be asked only during the command and never with --json (Z1.8.3a).
        with prompting(not json_mode):
            returned = command.main(args=args, prog_name="infra", standalone_mode=False)
    except Blocked as exc:
        # A guard's decision, not a failure: exit code 2 or 3 from its findings.
        returned = CommandResult(findings=list(exc.findings), data=exc.data)
    except Failed as exc:
        # A known failure with its own code (e.g. TOOL-TIMEOUT-001), not CLI-INTERNAL-001.
        returned = CommandResult(findings=list(exc.findings))
    except LeftBehind as exc:
        # The cause as without it, plus what the user has to remove (impl-rv Z1.2.5i r1).
        if not isinstance(exc.cause, KeyboardInterrupt | EOFError | typer.Abort):
            return _emit_internal_error(exc.cause, json_mode=json_mode, left=exc.findings)
        said = "Interrupted." if isinstance(exc.cause, KeyboardInterrupt) else "Aborted."
        returned = CommandResult(findings=[_interrupted_finding(said), *exc.findings])
    except KeyboardInterrupt:
        returned = CommandResult(findings=[_interrupted_finding("Interrupted.")])
    except typer.Abort, EOFError:
        returned = CommandResult(findings=[_interrupted_finding("Aborted.")])
    except typer.TyperException as exc:
        if getattr(exc, "exit_code", 1) == 2:
            finding, stderr_prefix = _usage_finding(exc)
        else:
            finding = _cli_finding("CLI-ERROR-001", exc.format_message())
        returned = CommandResult(findings=[finding])
    except SystemExit as exc:
        # Raised inside Typer for a broken pipe or shell completion (_INFRA_COMPLETE).
        return ExitCode.OK if exc.code in {0, None} else ExitCode.ERROR
    except OSError as exc:
        # Typer writes --help and --version itself and handles neither Windows'
        # EINVAL for a closed pipe nor other write errors such as a full disk. Only
        # a stdout that still refuses its buffered text counts as an output failure;
        # the same errno from a command is an ordinary error.
        if not _safe_write(sys.stdout, ""):
            return ExitCode.ERROR
        return _emit_internal_error(exc, json_mode=json_mode)
    except Exception as exc:
        return _emit_internal_error(exc, json_mode=json_mode)

    result = _result_from_return(returned, text_exit_allowed)
    if isinstance(result, int):
        return result
    return _emit(result, json_mode=json_mode, stderr_prefix=stderr_prefix)


def _emit_internal_error(
    exc: BaseException, *, json_mode: bool, left: Sequence[Finding] = ()
) -> int:
    if os.environ.get("INFRA_DEBUG") == "1":
        # Frames and types only, never the text of an exception (plan Z1.3.9, D6).
        _safe_write(sys.stderr, format_trace(exc))
    finding = _internal_finding(f"Unexpected error: {type(exc).__name__}.")
    return _emit(CommandResult(findings=[finding, *left]), json_mode=json_mode, stderr_prefix="")


def _emit(result: CommandResult, *, json_mode: bool, stderr_prefix: str) -> int:
    code = exit_code_for(result.findings)
    if json_mode:
        written = _safe_write(sys.stdout, render_json(Envelope.from_result(code, result)))
    else:
        written = True
        if stderr_prefix or result.findings:
            written = _safe_write(sys.stderr, stderr_prefix + render_findings(result.findings))
        if result.text is not None:
            written = _safe_write(sys.stdout, result.text) and written
    return code if written else ExitCode.ERROR


def _safe_write(stream: IO[str], text: str) -> bool:
    """Write without raising: a closed pipe is silent, other stdout errors are reported."""
    try:
        return write_output(stream, text)
    except OSError as exc:
        _silence(stream)
        if stream is sys.stdout:
            _report_output_error(exc)
        return False


def _report_output_error(exc: OSError) -> None:
    reason = exc.strerror or type(exc).__name__
    finding = _cli_finding(
        "CLI-OUTPUT-001",
        f"Could not write to stdout: {reason}. Check where the output is redirected.",
    )
    try:
        write_output(sys.stderr, render_findings([finding]))
    except OSError:
        _silence(sys.stderr)


def _interrupt_on_termination() -> None:
    # POSIX: a stop request (docker stop, a cancelled CI job, a closed terminal) takes
    # the Ctrl+C path, so the runner kills the tool's process tree, which lives in a
    # session of its own and would otherwise be orphaned.
    if sys.platform != "win32":

        def interrupt(_signum: int, _frame: object) -> None:
            raise KeyboardInterrupt

        for sig in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, interrupt)


def entrypoint() -> NoReturn:
    """Console script: UTF-8 and LF on both streams, then exit with ``main``'s code."""
    for stream, errors in ((sys.stdout, "strict"), (sys.stderr, "backslashreplace")):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", newline="\n", errors=errors)
    _interrupt_on_termination()
    try:
        code = main(sys.argv[1:])
    except KeyboardInterrupt:
        code = ExitCode.ERROR
    # Flush now, while a failing stdout can still be silenced; a failing flush at
    # interpreter shutdown would turn the exit code into 120.
    if not _safe_write(sys.stdout, ""):
        code = ExitCode.ERROR
    sys.exit(code)


app = build_app()
