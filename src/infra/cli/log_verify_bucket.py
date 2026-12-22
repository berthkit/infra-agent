"""``infra log verify-bucket``: the decision log of the current stage in its bucket and the
bucket's protection, behind the account guard (plan Z1.11.7i, D1, D7, D8).

The chain is the stage of the directory, never an argument: the guard checks the account of
that stage, and the body reads that chain. ``--anchor`` is parsed by Typer while it reads the
options (A16), so a malformed anchor is ``CLI-USAGE-001`` before the guard runs, with the
text of ``infra log verify``, which imports ``parse_anchor`` from here (A1, A14). The ports
come from ``CloudPorts`` (``build_app(cloud=...)`` in tests, the real ones otherwise); the
log's backend is built only when the body runs, behind the guard.
"""

import re
from typing import Annotated, Final

import typer

from infra.adapters.catalog import load_catalogs
from infra.adapters.fs.discovery import LocalRepoContext
from infra.app.log_verify_bucket import verify_log_bucket
from infra.cli.cloud import CloudPorts, GuardedSession, cloud_command
from infra.cli.context_options import (
    AwsProfileOption,
    ClientOption,
    EnvOption,
    ProjectOption,
    RepoOption,
    ScwProfileOption,
)
from infra.cli.output import CommandResult
from infra.domain.log.chain import Anchor

ANCHOR_PATTERN: Final = re.compile(r"([1-9][0-9]{0,7}):([0-9a-f]{64})")
_HELP: Final = (
    "Check the decision log of the stage of this directory in the log bucket, and the "
    "bucket's Object Lock: the chain, the retention of every entry and the default rule. "
    "A cloud command behind the account guard; it reads and never writes."
)


def parse_anchor(value: str | None) -> Anchor | None:
    """``SEQ:HASH``; the message never repeats the value."""
    if value is None:
        return None
    found = ANCHOR_PATTERN.fullmatch(value)
    if found is None:
        msg = (
            "must be SEQ:HASH: SEQ a number from 1 to 99999999 without leading zeros, "
            "HASH 64 lowercase hex digits"
        )
        raise typer.BadParameter(msg, param_hint="--anchor")
    return Anchor(int(found.group(1)), found.group(2))


def register_verify_bucket(log: typer.Typer, cloud: CloudPorts) -> None:
    """Add ``verify-bucket`` to the group ``log``; nothing of ``cloud`` is called here."""

    @log.command("verify-bucket", help=_HELP)
    @cloud_command(cloud.guards)
    def log_verify_bucket(
        session: GuardedSession,
        repo_context: LocalRepoContext,
        anchor: Annotated[
            Anchor | None,
            typer.Option(
                "--anchor",
                parser=parse_anchor,
                metavar="SEQ:HASH",
                help="A trusted position of the chain; without it a cut end is not seen.",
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
        del repo, client, project, env, aws_profile, scw_profile  # read by cloud_command
        # Only the files of the repository: the tenancy and the context are the session's.
        result = verify_log_bucket(
            session,
            repo_context,
            repo_context.decision_queue,
            cloud.log_backend(),
            load_catalogs()["aws"],
            anchor,
        )
        return CommandResult(data=result.data(), text=result.text())


__all__ = ["ANCHOR_PATTERN", "parse_anchor", "register_verify_bucket"]
