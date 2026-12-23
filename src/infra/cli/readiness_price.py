"""``infra readiness price`` (plan Z2.6.1, D1-D3): a local command that uses the network.

No option, variable or file chooses another price list. ``register_price`` keeps ``main.py`` to
one line for it.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from typer.core import TyperCommand

from infra import __version__
from infra.adapters.fs.readiness_files import ReadinessFiles
from infra.adapters.price_list import public_price_list
from infra.app.readiness_price import price_report
from infra.cli.cloud import local_command
from infra.cli.output import CommandResult

_HELP = (
    "Print the rows of cost.target for the readiness file FILE from the public price list of "
    "Scaleway, with their source and date. Uses the network without an account; sends nothing "
    "of FILE and never changes it."
)


def register_price(group: typer.Typer, cls: type[TyperCommand]) -> None:
    """Add ``price`` to the group ``infra readiness``."""

    @group.command("price", cls=cls, help=_HELP)
    @local_command("downloads the public price list of Scaleway; no client cloud account")
    def price(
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
        today = datetime.now(UTC).date()  # read once, here
        result = price_report(
            files.read(), files.source.name, public_price_list(), today, __version__
        )
        return CommandResult(data=result.data(), text=result.text())
