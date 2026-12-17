"""Exactly the commands in CONTEXT_COMMANDS have the context options (plan Z1.2.3, D10)."""

from typing import Any

import typer

from infra.cli.context_options import CONTEXT_COMMANDS, CONTEXT_OPTIONS
from infra.cli.main import app


def _commands(command: Any, path: tuple[str, ...]) -> list[tuple[tuple[str, ...], Any]]:
    found = [(path, command)]
    for name, sub in sorted(getattr(command, "commands", {}).items()):
        found.extend(_commands(sub, (*path, name)))
    return found


def _options(command: Any) -> set[str]:
    return {opt for param in command.params for opt in getattr(param, "opts", [])}


def test_context_commands_have_every_option_and_others_none() -> None:
    root = typer.main.get_command(app)
    listed = set()
    for path, command in _commands(root, ()):
        options = _options(command)
        if path in CONTEXT_COMMANDS:
            listed.add(path)
            assert set(CONTEXT_OPTIONS) <= options, path
        else:
            assert not set(CONTEXT_OPTIONS) & options, path
    assert listed == set(CONTEXT_COMMANDS)


def test_no_option_reads_an_environment_variable() -> None:
    # D5: a context kept in the shell would switch clients silently.
    root = typer.main.get_command(app)
    for _path, command in _commands(root, ()):
        for param in command.params:
            assert not getattr(param, "envvar", None), param.name
