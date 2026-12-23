"""``infra render``: the OpenTofu code of one stage into its ``generated/`` (plan Z1.5.9c, D1,
D5-D7; plan Z1.5.9e, E1, E3).

The command is registered by ``register_render`` inside ``build_app``, so ``main.py`` gets two
lines. It has no flag and no environment variable with a lock of modules: the lock is the one
shipped with infra (``load_modules_lock``). A module without an entry ends with
``RENDER-SUPPORT-001`` and a broken lock with exit code 1, both before anything is written
(D6; plan Z1.5.1a, D1). The writing starts only after ``render_stage`` returned; ``Failed``
and ``Blocked`` before it leave the repository as it was (D7).
"""

from datetime import UTC, datetime
from typing import Annotated

import typer

from infra.adapters.catalog import load_catalogs
from infra.adapters.fs.discovery import discover
from infra.adapters.modules_lock import load_modules_lock
from infra.adapters.templates import load_templates
from infra.app.render import RenderRequest, render_stage, write_rendered
from infra.cli.cloud import local_command
from infra.cli.context_options import (
    AwsProfileOption,
    ClientOption,
    EnvOption,
    ProjectOption,
    RepoOption,
    ScwProfileOption,
    context_request,
    start_directory,
)
from infra.cli.output import CommandResult

__all__ = ["register_render"]

_HELP = (
    "Render the OpenTofu code of one stage of an environment into its generated/ directory. "
    "Offline; writes no other file."
)


def register_render(app: typer.Typer) -> None:
    """Add ``infra render`` to ``app``."""

    @app.command("render", help=_HELP)
    @local_command("writes generated/ of one stage in the client repository, offline")
    def render(
        stage: Annotated[
            str | None,
            typer.Argument(
                help="The stage (default: the stage of the current directory).",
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
        found = discover(start_directory(), repo)
        rendered = render_stage(
            RenderRequest(context, stage),  # STAGE as given: "" is no stage (S10)
            found,
            found.environments,
            found.environment_reader,
            found,
            found,
            load_catalogs(),
            load_templates(),
            load_modules_lock(),
            today=datetime.now(UTC).date(),  # read once, here (E3)
        )
        result = write_rendered(rendered, found)
        warnings = list(rendered.findings)  # they keep exit code 0 (W6)
        return CommandResult(findings=warnings, data=result.data(), text=result.text())
