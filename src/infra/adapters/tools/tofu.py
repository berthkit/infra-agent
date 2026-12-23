"""The one way infra runs ``tofu``: a closed list of commands, on files a render wrote, cut
off from the configuration of the machine.

- **The list.** ``COMMANDS`` has every allowed command with whole arguments: no value, no
  position, no other spelling (``-chdir=x``, ``--check``). Anything else is
  ``TOFU-COMMAND-001`` before ``tofu`` is even looked for, so no code of infra can apply,
  destroy or change a state. A new command is a new row, in the change that calls it.
- **Accounts.** A row with ``cloud`` reads the state or its key and needs the ``ToolEnv`` the
  guard of the account gave (``TOFU-COMMAND-002``). The others have no account: they get no
  ``ToolEnv``, no file of credentials and no instance metadata, though ``init`` still
  downloads modules and providers.
- **The working directory.** ``tofu_work`` writes the bytes of a render into a new directory
  for its owner only, never the files of a client repository, and removes it. Every run
  gets the configuration of the command line of ``infra.domain.tofu``, checked before each
  process: without the file ``tofu`` only warns and runs providers from the home directory.

``TofuWork`` is built only by ``tofu_work``, and ``run_tool`` is not called with ``tofu``
anywhere else; ``tests/tools/test_tofu_boundary.py`` holds both.
"""

import os
import shutil
import stat
import tempfile
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from infra.adapters.tools.doctor import require_tool
from infra.adapters.tools.runner import BASE_ENV, ToolRun, run_tool
from infra.domain.render.generated import GENERATED_FILES
from infra.domain.results import Blocked, Failed, Finding, LeftBehind
from infra.domain.tofu import CLI_CONFIG, ENFORCE_SIGNATURES, SOURCE, output_finding
from infra.ports.aws_identity import ToolEnv

COMMAND: Final = "TOFU-COMMAND-001"
ACCOUNT: Final = "TOFU-COMMAND-002"
CONFIG: Final = "TOFU-CONFIG-001"
CLEANUP: Final = "TOFU-CLEANUP-001"
PREFIX: Final = "infra-tofu-"
_MIB: Final = 2**20
_CONFIG_VARIABLE: Final = "TF_CLI_CONFIG_FILE"
# Of a ToolEnv: they would change what tofu runs (TF_ENCRYPTION can name a command).
_RESERVED: Final = ("TF_", "TOFU_", "OPENTOFU_", "TERRAFORM_CONFIG")
# main.go of OpenTofu: a file of the configuration that is missing or has an error.
_CONFIG_PROBLEM: Final = "There are some problems with the CLI configuration"
_CREATE_FLAGS: Final = (
    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
)
_REMOVE_TRIES: Final = 20
_REMOVE_PAUSE: Final = 0.1


@dataclass(frozen=True, slots=True)
class Command:
    """One row of the list: the words of the command and its flags as whole arguments."""

    words: tuple[str, ...]
    required: frozenset[str]
    stdout_limit: int  # bytes; every row has its own
    cloud: bool = False
    optional: frozenset[str] = frozenset({"-no-color"})

    def __post_init__(self) -> None:
        if self.stdout_limit <= 0:
            msg = "a command needs a limit of its output"
            raise ValueError(msg)

    def allows(self, args: tuple[str, ...]) -> bool:
        flags = args[len(self.words) :]
        return (
            args[: len(self.words)] == self.words
            and len(set(flags)) == len(flags)
            and self.required <= set(flags) <= self.required | self.optional
        )


_LOCKED: Final = frozenset({"-input=false", "-lockfile=readonly"})
COMMANDS: Final = (
    Command(("fmt",), frozenset({"-check"}), _MIB),
    Command(("init",), _LOCKED | {"-backend=false"}, _MIB),
    Command(
        ("validate",),
        frozenset({"-json"}),
        _MIB,
        optional=frozenset({"-no-color", "-no-tests"}),
    ),
    # init without -backend=false reads the backend and its key: a command of the cloud.
    Command(("init",), _LOCKED, _MIB, cloud=True),
    Command(("state", "pull"), frozenset(), 64 * _MIB, cloud=True),
)


@dataclass(frozen=True)
class TofuWork:
    """The working copy of a stage; ``cleanup_findings`` is filled when the block ends."""

    stage: Path
    config: Path
    cleanup_findings: list[Finding] = field(default_factory=list)


def _blocked(code: str, message: str) -> Blocked:
    return Blocked(Finding(source=SOURCE, severity="blocked", code=code, message=message))


def _write_new(path: Path, data: bytes) -> None:
    with os.fdopen(os.open(path, _CREATE_FLAGS, 0o600), "wb") as file:
        file.write(data)


def _remove(directory: Path) -> tuple[Finding, ...]:
    """Remove ``directory``, never what a link in it points to; retried, because on Windows a
    process that was just stopped can hold a file for a moment."""
    for attempt in range(_REMOVE_TRIES):
        if attempt:
            time.sleep(_REMOVE_PAUSE)
        try:
            shutil.rmtree(directory)
        except FileNotFoundError:
            return ()
        except OSError:
            continue
        return ()
    message = (
        f"The working copy of the stage, a directory {PREFIX}* in the temporary directory of "
        "the system, could not be removed; remove it by hand (it holds no credentials)."
    )
    return (Finding(source=SOURCE, severity="warning", code=CLEANUP, message=message),)


@contextmanager
def tofu_work(files: Mapping[str, bytes]) -> Iterator[TofuWork]:
    """A new directory with ``files``, the bytes a render gave by name, for ``run_tofu``.

    ``ValueError`` for a name outside ``GENERATED_FILES``. A failed clean-up is a warning in
    ``cleanup_findings``, or travels with the exception of the block."""
    if not set(files) <= GENERATED_FILES:
        msg = "tofu runs only on files of a render"
        raise ValueError(msg)
    root = Path(tempfile.mkdtemp(prefix=PREFIX))
    work = TofuWork(root / "stage", root / "tofurc")  # the file is outside what tofu reads
    try:
        work.stage.mkdir(mode=0o700)
        _write_new(work.config, CLI_CONFIG.encode("ascii"))
        for name in sorted(files):
            _write_new(work.stage / name, files[name])
        yield work
    except BaseException as exc:
        left = _remove(root)
        if not left:
            raise
        if isinstance(exc, Blocked):
            raise Blocked(*exc.findings, *left, data=exc.data) from None
        if isinstance(exc, Failed):
            raise Failed(*exc.findings, *left) from None
        raise LeftBehind(exc, *left) from exc
    else:
        work.cleanup_findings.extend(_remove(root))


def _command(args: Sequence[str]) -> tuple[tuple[str, ...], Command]:
    found = () if isinstance(args, str) else tuple(args)
    for command in COMMANDS:
        if command.allows(found):
            return found, command
    # Never the arguments: one of them can hold a value.
    raise _blocked(
        COMMAND,
        "infra does not run this command of tofu, or not with these arguments; report it as "
        "a bug. Changes in the cloud are made by a person from the package.",
    )


def _environment(work: TofuWork, env: ToolEnv | None) -> tuple[tuple[str, ...], dict[str, str]]:
    ours = {_CONFIG_VARIABLE: str(work.config), **ENFORCE_SIGNATURES}
    if env is None:
        missing = str(work.config.with_name("missing"))
        return BASE_ENV, {
            "AWS_CONFIG_FILE": missing,
            "AWS_SHARED_CONFIG_FILE": missing,  # read by the key provider of the state
            "AWS_SHARED_CREDENTIALS_FILE": missing,
            "AWS_EC2_METADATA_DISABLED": "true",
            "SCW_CONFIG_PATH": missing,
            **ours,
        }
    reserved = sorted(name for name in env.set_env if name.upper().startswith(_RESERVED))
    if reserved:
        msg = f"the environment of the guard has variables of tofu: {', '.join(reserved)}"
        raise ValueError(msg)
    return env.base_env, {**env.set_env, **ours}


def _check_config(work: TofuWork) -> None:
    try:
        info = work.config.lstat()
        ours = stat.S_ISREG(info.st_mode) and work.config.read_bytes() == CLI_CONFIG.encode("ascii")
    except OSError:
        ours = False
    if not ours:
        raise _blocked(
            CONFIG,
            "the configuration infra wrote for tofu is missing or changed, so tofu could run "
            "providers of this machine; nothing was run. Run the command again.",
        )


def _check_stderr(run: ToolRun, command: str) -> None:
    if _CONFIG_PROBLEM in " ".join(run.stderr_text().split()):
        raise _blocked(
            CONFIG,
            "tofu did not take the configuration infra wrote for it, so its result does not "
            "count. Run the command again; if it repeats, report it.",
        )
    if run.stderr_truncated:  # the warning above comes first, so it can be in the lost part
        raise Blocked(output_finding(command, "it wrote more messages than expected"))


def run_tofu(
    args: Sequence[str], *, work: TofuWork, timeout: float, env: ToolEnv | None = None
) -> ToolRun:
    """Run ``tofu args`` in ``work.stage``; the caller judges the exit code and the output.

    ``env`` comes from the guard of the account and goes only with a command of the cloud:
    with another one it is a ``ValueError``, so no provider gets credentials it does not
    need. Raises ``Blocked`` (``TOFU-COMMAND-00x``, ``TOFU-CONFIG-001``, ``TOFU-OUTPUT-002``,
    ``TOOL-CHECKSUM-001``) or ``Failed`` (``TOOL-*``)."""
    found, command = _command(args)
    if command.cloud and env is None:
        raise _blocked(
            ACCOUNT,
            "this command of tofu reads the cloud and needs the environment of the check of "
            "the account; report it as a bug.",
        )
    if not command.cloud and env is not None:
        msg = "a command of tofu without an account takes no environment of the guard"
        raise ValueError(msg)
    base_env, set_env = _environment(work, env)
    launch = require_tool("tofu")
    _check_config(work)
    run = run_tool(
        launch.executable,
        [*launch.prefix, *found],
        cwd=work.stage,
        timeout=timeout,
        base_env=base_env,
        set_env=set_env,
        stdout_limit=command.stdout_limit,
    )
    _check_stderr(run, command.words[0])
    return run
