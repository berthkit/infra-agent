"""The context options shared by commands that work in a client repository (Z1.2.3, D10).

Options sit on each such command, not on the root command: a root option works only before
the subcommand (research Z1.2.3, F24). No option reads an environment variable: a context
kept in the shell would switch clients silently (D5). ``tests/cli/test_context_options.py``
checks that exactly the commands in ``CONTEXT_COMMANDS`` have these options.
"""

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated

import typer

from infra.adapters.fs.discovery import logical_cwd
from infra.domain.context import ContextRequest

# Command paths (without "infra") that resolve a context.
CONTEXT_COMMANDS: frozenset[tuple[str, ...]] = frozenset(
    {
        ("context",),
        ("blueprint", "expand"),
        ("spec", "show"),
        ("log", "verify"),
        ("log", "verify-bucket"),
        ("validate",),
        ("render",),
    }
)
CONTEXT_OPTIONS = ("--repo", "--client", "--project", "--env", "--aws-profile", "--scw-profile")

RepoOption = Annotated[
    Path | None,
    typer.Option("--repo", help="Root of the client repository (default: search upward)."),
]
ClientOption = Annotated[
    str | None,
    typer.Option("--client", help="Expected client id; a different repository blocks."),
]
ProjectOption = Annotated[
    str | None, typer.Option("--project", help="Project, when the directory has none.")
]
EnvOption = Annotated[
    str | None, typer.Option("--env", help="Environment, when the directory has none.")
]
AwsProfileOption = Annotated[
    str | None,
    typer.Option("--aws-profile", help="AWS profile (default: AWS_PROFILE)."),
]
ScwProfileOption = Annotated[
    str | None,
    typer.Option("--scw-profile", help="Scaleway profile (default: SCW_PROFILE)."),
]


def context_request(
    *,
    client: str | None,
    project: str | None,
    env: str | None,
    aws_profile: str | None,
    scw_profile: str | None,
    environ: Mapping[str, str] = os.environ,
) -> ContextRequest:
    """Flags plus the profile variables (``AWS_PROFILE``, ``AWS_DEFAULT_PROFILE``,
    ``SCW_PROFILE``); a present empty variable stays ``""``."""
    return ContextRequest(
        client=client,
        project=project,
        environment=env,
        aws_profile_flag=aws_profile,
        aws_profile_env=environ.get("AWS_PROFILE"),
        aws_default_profile_env=environ.get("AWS_DEFAULT_PROFILE"),
        scw_profile_flag=scw_profile,
        scw_profile_env=environ.get("SCW_PROFILE"),
    )


def start_directory(environ: Mapping[str, str] = os.environ) -> Path:
    """The directory a command starts the search for the repository from: the one the user
    reached (``PWD`` on POSIX), as in ``infra validate``; a command module then needs no
    ``os.environ`` of its own (plan Z1.5.9e, A1)."""
    return logical_cwd(environ)
