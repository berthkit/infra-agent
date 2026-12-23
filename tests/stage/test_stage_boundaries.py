"""Two boundaries of the table of transitions (plan Z1.11.1a, D1, D12, I-13).

Every leaf command of ``infra`` either changes a status (``Command``) or is in
``NON_TRANSITION_COMMANDS`` below; a new command fails here until a task puts it in one of
the two. The set lives in this test, not in the domain (review D2 of the architect): it has
no caller in the code. The decision log imports ``infra.domain.stage``, so the stage never
imports the log, not even through a third module.
"""

from typing import Any

import grimp
import typer

from infra.cli.main import build_app
from infra.domain.stage import COMMANDS, TRANSITIONS

# Commands that read, or work only on local files: no row in the table, no entry, never a
# spec_hash (ADR-013, ADR-017: local commands do not change the status). The names of
# later commands of the plan are here already, so their tasks see the classification.
NON_TRANSITION_COMMANDS: frozenset[str] = frozenset(
    {
        "blueprint-expand",
        "check",
        "context",
        "doctor",
        "init",
        "log-verify",
        "log-verify-bucket",
        "readiness-price",
        "readiness-render",
        "render",
        "spec-schema",
        "spec-show",
        "stage-status",
        "stage-sync",
        "tools-install",
        "validate",
    }
)


def leaves(command: Any, path: tuple[str, ...] = ()) -> list[str]:
    subs = getattr(command, "commands", None)
    # Typer 0.27 has its own copy of click, so the type is not click.Group.
    if not isinstance(subs, dict):
        return ["-".join(path)]
    return [leaf for name, sub in sorted(subs.items()) for leaf in leaves(sub, (*path, name))]


def test_the_two_sets_of_commands_are_disjoint() -> None:
    assert NON_TRANSITION_COMMANDS.isdisjoint(COMMANDS)


def test_no_row_has_a_command_without_a_transition() -> None:
    assert not [edge for edge in TRANSITIONS if edge.command in NON_TRANSITION_COMMANDS]


def test_every_leaf_command_of_the_cli_is_classified_once() -> None:
    found = leaves(typer.main.get_command(build_app()))
    assert found  # the walk saw the tree
    assert "log-verify" in found
    unclassified = [
        name for name in found if (name in COMMANDS) == (name in NON_TRANSITION_COMMANDS)
    ]
    assert unclassified == []


def test_the_stage_never_imports_the_log() -> None:
    graph = grimp.build_graph("infra", cache_dir=None)
    assert "infra.domain.stage.transitions" in graph.modules
    assert not graph.chain_exists("infra.domain.stage", "infra.domain.log", as_packages=True)
    for module in graph.find_children("infra.domain.stage"):
        assert not graph.chain_exists(module, "infra.domain.log", as_packages=True), module
    # The other way round is real, so the check would see an edge (G1).
    assert graph.chain_exists("infra.domain.log", "infra.domain.stage", as_packages=True)
